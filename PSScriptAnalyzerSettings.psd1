@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        # Console output with colours is intended for an interactive hunt
        'PSAvoidUsingWriteHost',
        # Helper names describe what they return; no state is changed
        'PSUseShouldProcessForStateChangingFunctions',
        'PSUseSingularNouns'
    )
}
