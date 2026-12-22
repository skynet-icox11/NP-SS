from npss.assessment import assess

def test_sensitive_service_exposure_has_remediation():
    findings=assess([{'port':23},{'port':445},{'port':9999}])
    assert [item['port'] for item in findings]==[23,445]
    assert all(item['remediation'] for item in findings)
    assert all(item['classification']=='exposure-review' for item in findings)
