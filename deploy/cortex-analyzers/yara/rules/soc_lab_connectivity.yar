rule SOC_Lab_Analyzer_Connectivity
{
    meta:
        description = "Harmless lab marker for Cortex analyzer validation"
    strings:
        $marker = "SOC-LAB-ANALYZER-CHECK-20261111" ascii
    condition:
        $marker
}
