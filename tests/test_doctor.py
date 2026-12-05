from sentinel_core.doctor import inspect_environment


def test_doctor_is_inventory_only():
    result = inspect_environment()
    assert result["execution_performed"] is False
    assert result["network_access_performed"] is False
    assert len(result["available_tools"]) + len(result["unavailable_tools"]) == 7
