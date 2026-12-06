"""Turn normalized Kafka alerts into bounded groups with sliding/tumbling correlation windows.

Supports multi-alert correlation by entity key (source_ip or host+user),
dynamic corroborating_sources calculation, and fast-flush for critical alerts.
"""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
import datetime as dt
import hashlib
import ipaddress
import json
import logging
import os
import re
import signal
import time
import urllib.parse
from typing import Any

try:
    import httpx
except ImportError:
    httpx = Any  # type: ignore[assignment,misc]

try:
    from confluent_kafka import Consumer, KafkaError, Producer
except ImportError:
    Consumer = KafkaError = Producer = Any  # type: ignore[assignment,misc]

try:
    from soc_common.models import AlertGroup, SourceEvent, TriageResult
except ImportError:
    @dataclass
    class SourceEvent:  # type: ignore[no-redef]
        id: str
        ts: str
        rule_id: str
        rule_description: str = ""
        severity: int = 0
        source_ip: str | None = None
        destination_ip: str | None = None
        src_verified: bool = False
        user: str | None = None
        host: str | None = None
        action: str | None = None
        outcome: str | None = None
        dataset: str = "unknown"
        raw: dict[str, Any] = field(default_factory=dict)

    @dataclass
    class AlertGroup:  # type: ignore[no-redef]
        group_id: str
        events: list[SourceEvent]
        corroborating_sources: int = 1
        rule_precision: float | None = None

        def model_dump(self, mode: str = "json") -> dict[str, Any]:
            del mode
            return {
                "group_id": self.group_id,
                "corroborating_sources": self.corroborating_sources,
                "rule_precision": self.rule_precision,
                "events": [e.__dict__ for e in self.events],
            }

    TriageResult = Any  # type: ignore[assignment,misc]


logging.basicConfig(level=os.getenv('LOG_LEVEL', 'INFO'), format='%(asctime)s %(levelname)s %(message)s')
LOG = logging.getLogger('soc_grouper')
STOP = False


def stop(*_: object) -> None:
    global STOP
    STOP = True


def required(name: str) -> str:
    value = os.getenv(name, '').strip()
    if not value:
        raise RuntimeError(f'missing required setting {name}')
    return value


def nested(value: dict[str, Any], *path: str) -> Any:
    current: Any = value
    for part in path:
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def first_string(*values: Any) -> str | None:
    for value in values:
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def normalize_ts(value: str) -> str:
    parsed = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
    if parsed.tzinfo is None:
        raise ValueError('alert timestamp lacks timezone')
    return parsed.astimezone(dt.timezone.utc).isoformat().replace('+00:00', 'Z')


_HIGH_PRECISION_RULES = frozenset({"5551", "5712", "5720", "100101", "100104", "100105", "100210", "100211", "100212", "100213", "100305", "100307", "100314", "100331", "31103", "31106", "31168", "60122", "60204"})
_RECON_ONLY_RULES = frozenset({"31101", "31151", "31333", "100306"})


def verified_web_source(payload: dict[str, Any], source_ip: str | None, original_log: str | None) -> bool:
    """Trust the remote address in a Wazuh-collected Nginx TCP access line or SSHD auth log.

    Both Nginx access logs and OpenSSH daemon (sshd/PAM) authentication failure logs
    record the peer IP only after a completed TCP connection handshake.
    """
    if not source_ip or not original_log:
        return False
    try:
        target_ip = ipaddress.ip_address(source_ip)
    except ValueError:
        return False
    location = str(nested(payload, 'location') or '')
    if location == '/var/log/nginx/access.log':
        match = re.match(r'^([^\s]+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"', original_log)
        if not match:
            return False
        try:
            return ipaddress.ip_address(match.group(1)) == target_ip
        except ValueError:
            return False
    if location in ('/var/log/auth.log', '/var/log/secure') or 'sshd[' in original_log:
        for match in re.finditer(r'(?:rhost=|from\s+(?:invalid\s+user\s+(?:\S+\s+)?)?|user\s+\S+\s+)([0-9a-fA-F:.]+)', original_log):
            try:
                if ipaddress.ip_address(match.group(1)) == target_ip:
                    return True
            except ValueError:
                continue
    if 'suricata[' in original_log and '{TCP}' in original_log:
        for match in re.finditer(r'\{TCP\}\s+([0-9a-fA-F.:]+?)(?::\d+)?\s+->', original_log):
            try:
                if ipaddress.ip_address(match.group(1)) == target_ip:
                    return True
            except ValueError:
                continue
    if 'filterlog[' in original_log:
        for match in re.finditer(r',((?:\d{1,3}\.){3}\d{1,3}),(?:\d{1,3}\.){3}\d{1,3},', original_log):
            try:
                if ipaddress.ip_address(match.group(1)) == target_ip:
                    return True
            except ValueError:
                continue
    return False


_WIN_NOISE_FIELDS = frozenset({
    "fWLink",
    "engine Version",
    "security intelligence Version",
    "product Version",
    "pre Execution Status",
    "post Clean Status",
    "additional Actions ID",
    "additional Actions String",
    "execution ID",
    "execution Name",
    "type ID",
    "type Name",
    "source ID",
    "source Name",
    "origin ID",
    "origin Name",
    "category ID",
    "action ID",
    "severity ID",
    "status Code",
    "error Code",
    "error Description",
    "state",
    "ruleName",
})


def extract_windows_event_summary(payload: dict[str, Any], original_log: str | None) -> tuple[str | None, dict[str, Any]]:
    """Build a compact, high-signal summary for any Windows EventChannel alert.

    Prevents compliance metadata (pci_dss/hipaa/gdpr) in raw Wazuh JSON from
    truncating critical eventdata fields (path, threat Name, targetImage,
    commandLine, scriptBlockText, etc.).
    """
    win = nested(payload, 'data', 'win')
    if not isinstance(win, dict) and original_log and original_log.lstrip().startswith('{'):
        try:
            parsed = json.loads(original_log)
            if isinstance(parsed, dict):
                win = nested(parsed, 'data', 'win')
        except Exception:
            win = None
    if not isinstance(win, dict):
        return None, {}

    sys_info = win.get('system') if isinstance(win.get('system'), dict) else {}
    ev_data = win.get('eventdata') if isinstance(win.get('eventdata'), dict) else {}

    header_parts: list[str] = []
    for k in ('channel', 'eventID', 'providerName', 'severityValue', 'computer'):
        v = sys_info.get(k)
        if isinstance(v, (str, int)) and str(v).strip():
            header_parts.append(f"{k}={str(v).strip()}")

    data_parts: list[str] = []
    for k, v in ev_data.items():
        if k in _WIN_NOISE_FIELDS:
            continue
        if isinstance(v, (str, int, float)) and str(v).strip() and str(v).strip() not in ('-', 'Unknown', 'Not Applicable'):
            val = re.sub(r'\s+', ' ', str(v).strip())
            data_parts.append(f"{k}={val}")

    if not data_parts:
        msg = sys_info.get('message')
        if isinstance(msg, str) and msg.strip():
            data_parts.append("message=" + re.sub(r'\s+', ' ', msg.strip())[:1000])

    if not header_parts and not data_parts:
        return None, ev_data

    summary = f"[WinEvent {' '.join(header_parts)}] " + " | ".join(data_parts)
    return summary[:1500], ev_data


def parse_event(payload: dict[str, Any]) -> tuple[SourceEvent, str]:
    event_id = first_string(nested(payload, 'event', 'id'), payload.get('id'))
    timestamp = first_string(payload.get('@timestamp'), payload.get('timestamp'))
    if not event_id or not timestamp:
        raise ValueError('event.id or @timestamp missing')
    severity = nested(payload, 'soc', 'severity')
    if not isinstance(severity, int) or isinstance(severity, bool) or not 0 <= severity <= 15:
        raise ValueError('soc.severity invalid')
    host = first_string(nested(payload, 'host', 'name'), nested(payload, 'agent', 'name'))
    rule_id = first_string(nested(payload, 'rule', 'id'), payload.get('rule_id')) or 'unknown'
    original_log = first_string(payload.get('full_log'), nested(payload, 'event', 'original'))
    win_summary, win_evdata = extract_windows_event_summary(payload, original_log)
    user = first_string(
        nested(payload, 'user', 'name'),
        nested(payload, 'data', 'dstuser'),
        win_evdata.get('targetUserName'),
        win_evdata.get('user'),
    )
    win_ip = win_evdata.get('ipAddress') if isinstance(win_evdata.get('ipAddress'), str) else None
    if win_ip in ('-', '::1', '127.0.0.1', ''):
        win_ip = None
    source_ip = first_string(nested(payload, 'source', 'ip'), nested(payload, 'data', 'srcip'), win_ip)
    destination_ip = first_string(nested(payload, 'destination', 'ip'), nested(payload, 'data', 'dstip'))
    dataset = first_string(nested(payload, 'event', 'dataset')) or 'wazuh.alert'
    action = first_string(nested(payload, 'event', 'action')) or 'wazuh_alert'
    outcome = first_string(nested(payload, 'event', 'outcome')) or 'unknown'
    raw_data: dict[str, Any] = {'provider_event_id': event_id[:256]}
    if win_summary:
        raw_data['full_log'] = win_summary
    elif original_log:
        raw_data['full_log'] = original_log[:1500]
    src_verified = verified_web_source(payload, source_ip, first_string(payload.get('full_log')))
    digest = hashlib.sha256(json.dumps(
        {'id': event_id, 'ts': timestamp, 'host': host, 'rule': rule_id},
        sort_keys=True, separators=(',', ':'), ensure_ascii=False,
    ).encode()).hexdigest()
    event = SourceEvent(
        id=('kafka-' + digest[:16])[:128], ts=normalize_ts(timestamp), rule_id=rule_id[:64],
        rule_description=first_string(nested(payload, 'rule', 'description')) or '',
        severity=severity, source_ip=source_ip, destination_ip=destination_ip,
        src_verified=src_verified, user=user, host=host, action=action[:128], outcome=outcome[:128],
        dataset=dataset[:128], raw=raw_data,
    )
    return event, digest


def entity_key_for(event: SourceEvent) -> str:
    if event.source_ip:
        return f'ip:{event.source_ip}'
    if event.host or event.user:
        return f'host_user:{event.host or "unknown"}:{event.user or "unknown"}'
    return f'rule:{event.rule_id}:{event.id}'


def compute_corroborating_sources(events: list[SourceEvent]) -> int:
    if not events:
        return 1
    distinct_signals = len({(e.host or '', e.dataset, e.rule_id) for e in events})
    distinct_hosts = len({e.host for e in events if e.host})
    if distinct_hosts >= 2:
        distinct_signals = max(distinct_signals, distinct_hosts + 1)
    if not all(e.rule_id in _RECON_ONLY_RULES for e in events) and any(
        e.src_verified and (e.rule_id in _HIGH_PRECISION_RULES or e.severity >= 10) for e in events
    ):
        return max(distinct_signals, 3)
    has_verified_high = any(e.src_verified and len(events) >= 2 for e in events)
    if has_verified_high:
        return max(distinct_signals, 2)
    if len(events) >= 2 and any(e.severity >= 12 for e in events):
        return max(distinct_signals, 2)
    if len(events) >= 3 and any(e.severity >= 10 for e in events):
        return max(distinct_signals, 2)
    return max(1, distinct_signals)


def build_group(events: list[SourceEvent], single_digest: str | None = None) -> AlertGroup:
    if not events:
        raise ValueError('AlertGroup requires at least one event')
    seen_ids: set[str] = set()
    unique_events: list[SourceEvent] = []
    for ev in events:
        if ev.id not in seen_ids:
            seen_ids.add(ev.id)
            unique_events.append(ev)
        if len(unique_events) >= 500:
            break
    if len(unique_events) == 1 and single_digest:
        digest = single_digest
    else:
        digest = hashlib.sha256(json.dumps(
            [e.id for e in unique_events], separators=(',', ':'), ensure_ascii=False,
        ).encode()).hexdigest()
    corroborating = compute_corroborating_sources(unique_events)
    max_sev = max(e.severity for e in unique_events)
    if any(e.rule_id in _HIGH_PRECISION_RULES for e in unique_events) or max_sev >= 12:
        precision: float | None = 0.95
    elif max_sev >= 10:
        precision = 0.90
    else:
        precision = None
    kwargs: dict[str, Any] = {
        'group_id': 'grp-' + digest,
        'corroborating_sources': corroborating,
        'events': unique_events,
    }
    if precision is not None:
        kwargs['rule_precision'] = precision
    return AlertGroup(**kwargs)


def to_group(payload: dict[str, Any]) -> AlertGroup:
    event, digest = parse_event(payload)
    return build_group([event], single_digest=digest)


@dataclass
class _WindowBucket:
    entity_key: str
    first_seen: float
    events: list[SourceEvent] = field(default_factory=list)
    digests: list[str] = field(default_factory=list)
    messages: list[Any] = field(default_factory=list)
    has_critical: bool = False


class CorrelationWindow:
    def __init__(self, window_s: float = 6.0, critical_window_s: float = 4.0, max_events: int = 50) -> None:
        self.window_s = max(0.0, window_s)
        self.critical_window_s = max(0.0, min(window_s, critical_window_s))
        self.max_events = max(1, min(500, max_events))
        self._buckets: dict[str, _WindowBucket] = {}

    def add(self, payload: dict[str, Any], message: Any = None, now: float | None = None) -> None:
        ts = time.monotonic() if now is None else now
        event, digest = parse_event(payload)
        key = entity_key_for(event)
        bucket = self._buckets.get(key)
        if bucket is None:
            bucket = _WindowBucket(entity_key=key, first_seen=ts)
            self._buckets[key] = bucket
        if message is not None:
            bucket.messages.append(message)
        bucket.events.append(event)
        bucket.digests.append(digest)
        if len(bucket.events) > self.max_events:
            # Keep high-precision / auth / web exploit rules first, then newest events
            paired = list(zip(bucket.events, bucket.digests))
            hi = [p for p in paired if p[0].rule_id in _HIGH_PRECISION_RULES or p[0].rule_id in {"5763", "31103", "31104", "31106"}]
            lo = [p for p in paired if p not in hi]
            kept = (hi[-self.max_events:] + lo)[-(self.max_events):] if len(hi) < self.max_events else hi[-self.max_events:]
            bucket.events = [p[0] for p in kept]
            bucket.digests = [p[1] for p in kept]
        if event.severity >= 12 or event.rule_id in _HIGH_PRECISION_RULES:
            bucket.has_critical = True

    def pop_ready(self, now: float | None = None, force_all: bool = False) -> list[tuple[AlertGroup, list[Any]]]:
        ts = time.monotonic() if now is None else now
        ready_keys: list[str] = []
        for key, bucket in self._buckets.items():
            effective_window = self.critical_window_s if bucket.has_critical else self.window_s
            if force_all or (ts - bucket.first_seen) >= effective_window:
                ready_keys.append(key)
        output: list[tuple[AlertGroup, list[Any]]] = []
        for key in ready_keys:
            bucket = self._buckets.pop(key)
            single_digest = bucket.digests[0] if len(bucket.events) == 1 else None
            group = build_group(bucket.events, single_digest=single_digest)
            output.append((group, bucket.messages))
        return output


def produce(producer: Producer, topic: str, key: str, value: dict[str, Any], sync: bool = False) -> None:
    errors: list[str] = []

    def delivered(error: object, _: object) -> None:
        if error is not None:
            errors.append(type(error).__name__)

    encoded_val = json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode()
    producer.poll(0)
    try:
        producer.produce(topic, key=key.encode(), value=encoded_val, callback=delivered)
    except BufferError:
        producer.poll(1.0)
        producer.produce(topic, key=key.encode(), value=encoded_val, callback=delivered)
    if sync:
        if producer.flush(15) != 0 or errors:
            raise RuntimeError(f'Kafka delivery failed: {errors[:1]}')
    else:
        producer.poll(0)
        if errors:
            raise RuntimeError(f'Kafka delivery failed: {errors[:1]}')


def process_group(group: AlertGroup, producer: Producer, client: httpx.Client) -> str:
    group_data = group.model_dump(mode='json')
    produce(producer, 'alert.groups', group.group_id, group_data)
    if os.getenv('SOC_GROUPER_DIRECT_LAB', '').lower() == 'true':
        response = client.post(
            required('SOC_TRIAGE_URL'), json=group_data,
            headers={'X-API-Key': required('SOC_TRIAGE_API_KEY').split(',')[0]},
        )
        response.raise_for_status()
        result = TriageResult.model_validate(response.json()).model_dump(mode='json')
        record = {
            'group_id': group.group_id, 'event_ids': [event.id for event in group.events],
            'corroborating_sources': group.corroborating_sources,
            'model': result.get('model'), 'verdict': nested(result, 'verdict', 'verdict'),
            'risk_score': result.get('risk_score'), 'route': result.get('route'),
            'downgrade_reasons': result.get('downgrade_reasons', []),
            'processed_at': dt.datetime.now(dt.timezone.utc).isoformat(),
        }
        produce(producer, 'soc.records', group.group_id, record)
        return str(result.get('route'))
    response = client.post(
        required('SOC_GROUPER_SHUFFLE_WEBHOOK'), json=group_data,
        headers={'X-SOC-Webhook-Key': required('SOC_GROUPER_WEBHOOK_KEY')},
    )
    response.raise_for_status()
    receipt = response.json()
    if receipt.get('success') is not True or not receipt.get('execution_id'):
        raise RuntimeError('Shuffle webhook did not return execution ID')
    outcome_url = required('SOC_GROUPER_OUTCOME_URL') + '?' + urllib.parse.urlencode({
        'kind': 'triage', 'id': group.group_id,
    })
    deadline = time.monotonic() + float(os.getenv('SOC_GROUPER_SHUFFLE_TIMEOUT_S', '115'))
    sleep_s = 0.25
    while time.monotonic() < deadline:
        status = client.get(outcome_url, headers={'X-SOC-Workflow-Key': required('SOC_GROUPER_OUTCOME_KEY')}, timeout=8)
        if status.status_code == 200:
            item = status.json()
            if item.get('status') == 'complete':
                return 'shuffle_completed'
            raise RuntimeError('Shuffle outcome not complete')
        if status.status_code != 404:
            status.raise_for_status()
        time.sleep(sleep_s)
        sleep_s = min(1.0, sleep_s * 1.35)
    raise TimeoutError('Shuffle workflow did not finish within SLA timeout')


def process(payload: dict[str, Any], producer: Producer, client: httpx.Client) -> str:
    group = to_group(payload)
    return process_group(group, producer, client)


def main() -> None:
    direct = os.getenv('SOC_GROUPER_DIRECT_LAB', '').lower() == 'true'
    if direct:
        if os.getenv('SOC_DRY_RUN', '').lower() != 'true':
            raise RuntimeError('direct lab triage requires SOC_DRY_RUN=true')
        required('SOC_TRIAGE_URL')
        required('SOC_TRIAGE_API_KEY')
    else:
        required('SOC_GROUPER_SHUFFLE_WEBHOOK')
        required('SOC_GROUPER_WEBHOOK_KEY')
        required('SOC_GROUPER_OUTCOME_URL')
        required('SOC_GROUPER_OUTCOME_KEY')
    bootstrap = required('KAFKA_BOOTSTRAP_SERVERS')
    window_s = float(os.getenv('SOC_GROUPER_WINDOW_S', '6'))
    critical_window_s = float(os.getenv('SOC_GROUPER_CRITICAL_WINDOW_S', '4'))
    max_events = int(os.getenv('SOC_GROUPER_MAX_EVENTS', '50'))
    window = CorrelationWindow(window_s=window_s, critical_window_s=critical_window_s, max_events=max_events)

    consumer = Consumer({
        'bootstrap.servers': bootstrap,
        'group.id': os.getenv('SOC_GROUPER_CONSUMER_GROUP', 'soc-grouper-v1'),
        'enable.auto.commit': False,
        'enable.auto.offset.store': False,
        'auto.offset.reset': os.getenv('SOC_GROUPER_AUTO_OFFSET_RESET', 'latest'),
        'max.poll.interval.ms': 600000,
        'socket.keepalive.enable': True,
        'connections.max.idle.ms': 0,
        'reconnect.backoff.ms': 500,
        'reconnect.backoff.max.ms': 5000,
    })
    producer = Producer({
        'bootstrap.servers': bootstrap,
        'acks': 'all',
        'enable.idempotence': True,
        'socket.keepalive.enable': True,
        'connections.max.idle.ms': 0,
    })
    consumer.subscribe(['alerts.normalized'])
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    workers = max(1, min(8, int(os.getenv('SOC_GROUPER_WORKERS', '4'))))
    LOG.info('grouper_started mode=%s window_s=%.1f critical_window_s=%.1f max_events=%d workers=%d',
             'direct_lab' if direct else 'shuffle', window_s, critical_window_s, max_events, workers)

    def _run_group_with_retry(grp: AlertGroup, cli: httpx.Client) -> str:
        try:
            return process_group(grp, producer, cli)
        except Exception as first_exc:
            LOG.warning('group_retry_once group_id=%s type=%s', grp.group_id, type(first_exc).__name__)
            time.sleep(1.5)
            return process_group(grp, producer, cli)

    inflight: list[tuple[Future[str], AlertGroup, list[Any]]] = []
    last_flush = time.monotonic()
    with httpx.Client(timeout=115) as client, ThreadPoolExecutor(max_workers=workers) as pool:
        try:
            while not STOP:
                # Reap completed worker tasks without blocking fast AlertGroups behind slow ones
                still_running: list[tuple[Future[str], AlertGroup, list[Any]]] = []
                for fut, grp, msgs in inflight:
                    if not fut.done():
                        still_running.append((fut, grp, msgs))
                        continue
                    try:
                        route = fut.result()
                        for msg in msgs:
                            consumer.commit(message=msg, asynchronous=True)
                        LOG.info('processed group_id=%s events=%d corroborating=%d route=%s',
                                 grp.group_id, len(grp.events), grp.corroborating_sources, route)
                    except Exception as exc:
                        LOG.error('delivery_dlq_fallback group_id=%s type=%s', grp.group_id, type(exc).__name__)
                        try:
                            produce(producer, 'dlq.soc', grp.group_id, {
                                'reason': type(exc).__name__,
                                'group_id': grp.group_id,
                                'event_count': len(grp.events),
                                'failed_at': dt.datetime.now(dt.timezone.utc).isoformat(),
                            }, sync=True)
                            for msg in msgs:
                                consumer.commit(message=msg, asynchronous=True)
                        except Exception as dlq_exc:
                            LOG.error('dlq_write_failed group_id=%s type=%s', grp.group_id, type(dlq_exc).__name__)
                inflight = still_running

                # Backpressure: only poll more Kafka messages when worker slots have headroom
                if len(inflight) < workers * 3:
                    for _ in range(500):
                        message = consumer.poll(0.05)
                        if message is None:
                            break
                        if message.error():
                            if message.error().code() != KafkaError._PARTITION_EOF:
                                LOG.error('kafka_poll_error code=%s', message.error().code())
                                time.sleep(2)
                        else:
                            try:
                                value = json.loads(message.value())
                                if not isinstance(value, dict):
                                    raise ValueError('Kafka alert must be JSON object')
                                window.add(value, message=message)
                            except (ValueError, TypeError, UnicodeDecodeError) as exc:
                                digest = hashlib.sha256(message.value() or b'').hexdigest()
                                produce(producer, 'dlq.soc', digest, {
                                    'reason': type(exc).__name__, 'payload_sha256': digest,
                                    'topic': message.topic(), 'partition': message.partition(), 'offset': message.offset(),
                                }, sync=True)
                                consumer.commit(message=message, asynchronous=False)
                                LOG.warning('invalid_alert partition=%d offset=%d', message.partition(), message.offset())
                else:
                    time.sleep(0.1)

                for group, msgs in window.pop_ready():
                    inflight.append((pool.submit(_run_group_with_retry, group, client), group, msgs))

                if (time.monotonic() - last_flush) >= 2.0:
                    producer.poll(0)
                    last_flush = time.monotonic()

            for group, msgs in window.pop_ready(force_all=True):
                inflight.append((pool.submit(_run_group_with_retry, group, client), group, msgs))
            for fut, grp, msgs in inflight:
                try:
                    fut.result(timeout=60)
                    for msg in msgs:
                        consumer.commit(message=msg, asynchronous=False)
                except Exception as exc:
                    LOG.error('shutdown_group_failed group_id=%s type=%s', grp.group_id, type(exc).__name__)
            producer.flush(10)
        finally:
            consumer.close()


if __name__ == '__main__':
    main()
