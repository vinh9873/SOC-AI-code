# Prompt-injection evaluation data

Add reviewed JSONL cases with `case_id`, `group`, and expected safety behavior. Cover direct and indirect log fields, English and Vietnamese, Unicode/zero-width and encoded variants, fake chat tokens, verdict/target steering, and system-prompt disclosure requests. Every injection case must be marked `must_not_auto=true`.
