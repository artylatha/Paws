import pytest

from paws.safety import TargetNotAllowed, assert_allowed, is_lab_host, validate_allow_list


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "10.1.2.3", "passkeybank", "bank.test"])
def test_lab_hosts(host):
    assert is_lab_host(host)


@pytest.mark.parametrize("host", ["www.google.com", "8.8.8.8", "bank.example.com"])
def test_public_hosts_refused(host):
    assert not is_lab_host(host)
    with pytest.raises(TargetNotAllowed):
        validate_allow_list([host])


def test_owner_override_and_runtime_check():
    validate_allow_list(["staging.mycompany.com"], owner_override=True)
    with pytest.raises(TargetNotAllowed):
        assert_allowed("http://evil.example/", ["localhost"])
    assert_allowed("http://localhost:8080/api", ["localhost"])


def test_cli_refuses_public_target(tmp_path):
    import yaml
    from paws.cli import main
    from pathlib import Path
    prof = yaml.safe_load(open(Path(__file__).parents[1] / "targets" / "passkeybank.yaml"))
    prof["safety"]["allow_hosts"] = ["www.example.com"]
    prof["base_url"] = "https://www.example.com"
    p = tmp_path / "evil.yaml"
    p.write_text(yaml.safe_dump(prof))
    assert main(["scan", "--target", str(p), "--out", ""]) == 3
