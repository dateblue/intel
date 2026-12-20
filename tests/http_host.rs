#[path = "../vendor/clash-lib/src/app/dispatcher/sb_http_host.rs"]
mod sb_http_host;

#[test]
fn sniff_host_never_invents_a_domain_from_an_ip_literal() {
    use sb_http_host::host_name;
    for input in [
        "2409:8c54:871:3053::12a",
        "[2409:8c54:871:3053::12a]:80",
        "2001:db8::1",
        "::1",
        "192.0.2.1:443",
        "2409:80",
        "a.test:443:80",
        "a.test:99999",
        "example.test:",
        ":80",
        "",
    ] {
        assert_eq!(host_name(input), None, "{input}");
    }
    assert_eq!(host_name("example.test:443"), Some("example.test"));
    assert_eq!(host_name("a.example.test."), Some("a.example.test"));
    assert_eq!(host_name("localhost:80"), Some("localhost"));
}
