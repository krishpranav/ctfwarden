"""Tests for extracting network target references from shell command text."""

import pytest

from ctfwarden.scope.extract import ReferenceKind, extract_references

Ref = tuple[ReferenceKind, str, int | None]


def refs(command: str, extra_tlds: frozenset[str] = frozenset()) -> list[Ref]:
    return [(r.kind, r.value, r.port) for r in extract_references(command, extra_tlds=extra_tlds)]


ADDRESS = ReferenceKind.ADDRESS
NETWORK = ReferenceKind.NETWORK
HOST = ReferenceKind.HOST


class TestAddressesAndNetworks:
    def test_bare_ipv4(self) -> None:
        assert refs("nmap -sV 10.10.11.23") == [(ADDRESS, "10.10.11.23", None)]

    def test_ipv4_with_port(self) -> None:
        assert refs("nc 10.10.11.23:4444") == [(ADDRESS, "10.10.11.23", 4444)]

    def test_ipv4_cidr_is_normalised(self) -> None:
        assert refs("nmap 10.10.11.5/24") == [(NETWORK, "10.10.11.0/24", None)]

    def test_bare_ipv6(self) -> None:
        assert refs("ping6 fd00::10") == [(ADDRESS, "fd00::10", None)]

    def test_ipv6_cidr(self) -> None:
        assert refs("nmap -6 fd00::/64") == [(NETWORK, "fd00::/64", None)]

    def test_loopback_is_still_reported(self) -> None:
        assert refs("curl http://127.0.0.1:8000/") == [(ADDRESS, "127.0.0.1", 8000)]


class TestUrls:
    def test_url_with_ip_and_port(self) -> None:
        assert refs("curl http://10.10.11.23:8080/login") == [(ADDRESS, "10.10.11.23", 8080)]

    def test_url_with_hostname(self) -> None:
        assert refs("curl -sk https://box.htb/admin") == [(HOST, "box.htb", None)]

    def test_url_with_userinfo_and_port(self) -> None:
        assert refs("curl http://user:pass@app.box.htb:8443/") == [(HOST, "app.box.htb", 8443)]

    def test_url_with_bracketed_ipv6(self) -> None:
        assert refs("curl http://[fd00::10]:8080/") == [(ADDRESS, "fd00::10", 8080)]

    def test_url_host_is_lowercased(self) -> None:
        assert refs("curl http://BOX.HTB/") == [(HOST, "box.htb", None)]

    def test_invalid_port_is_dropped(self) -> None:
        assert refs("curl http://10.10.11.23:99999/") == [(ADDRESS, "10.10.11.23", None)]

    def test_unresolved_shell_variable_is_not_a_reference(self) -> None:
        assert refs("curl http://$TARGET/") == []


class TestUserAtHost:
    def test_ssh_to_ip(self) -> None:
        assert refs("ssh admin@10.10.11.23") == [(ADDRESS, "10.10.11.23", None)]

    def test_ssh_to_hostname(self) -> None:
        assert refs("ssh -p 2222 dev@box.htb") == [(HOST, "box.htb", None)]


class TestBareHostnames:
    def test_ctf_pseudo_tld(self) -> None:
        assert refs("nmap -p- box.htb") == [(HOST, "box.htb", None)]

    def test_common_public_tld(self) -> None:
        assert refs("ping -c1 example.com") == [(HOST, "example.com", None)]

    def test_host_with_port(self) -> None:
        assert refs("nc chall.example.org:31337") == [(HOST, "chall.example.org", 31337)]

    def test_unknown_tld_needs_extra_tlds(self) -> None:
        assert refs("ping dc01.corp.acme") == []
        assert refs("ping dc01.corp.acme", extra_tlds=frozenset({"acme"})) == [
            (HOST, "dc01.corp.acme", None)
        ]


class TestNonReferences:
    @pytest.mark.parametrize(
        "command",
        [
            "python3 exploit.py",
            "cat notes.md",
            "ldd libc.so.6",
            "tar xzf archive.tar.gz",
            "bash run.sh",
            "python3 -c \"import os.path; print(os.path.join('a', 'b'))\"",
            "pip install pkg==1.2.3.4",
            "echo v1.2.3.4",
            "echo 999.1.1.1",
            "date -s 12:30:45",
            "ip link set dev eth0 address aa:bb:cc:dd:ee:ff",
            "cat /usr/local/etc/config",
            "g++ -o out main.cpp && ./out std::string",
        ],
    )
    def test_ignores_non_network_tokens(self, command: str) -> None:
        assert refs(command) == []


class TestCommandShapes:
    def test_nested_shell_quoting(self) -> None:
        assert refs('bash -c "curl -s http://10.10.11.23/"') == [(ADDRESS, "10.10.11.23", None)]

    def test_trailing_punctuation(self) -> None:
        assert refs("echo 10.10.11.23, 10.10.11.24;") == [
            (ADDRESS, "10.10.11.23", None),
            (ADDRESS, "10.10.11.24", None),
        ]

    def test_duplicates_are_collapsed(self) -> None:
        assert refs("ping 10.10.11.23; ping 10.10.11.23") == [(ADDRESS, "10.10.11.23", None)]

    def test_references_are_in_command_order(self) -> None:
        assert refs("curl http://box.htb/ && ping 10.10.11.23") == [
            (HOST, "box.htb", None),
            (ADDRESS, "10.10.11.23", None),
        ]

    def test_reference_keeps_raw_text_for_messages(self) -> None:
        (reference,) = extract_references("curl http://10.10.11.23:8080/x")
        assert reference.raw == "http://10.10.11.23:8080"
