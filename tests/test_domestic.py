from adgate.domestic import parse_apnic_cn_ipv4


def test_parse_apnic_cn_ipv4():
    text = "\n".join([
        "2|apnic|CN|ipv4|203.0.113.0|256|20200101|allocated|",
        "2|apnic|US|ipv4|198.51.100.0|256|20200101|allocated|",
    ])
    assert parse_apnic_cn_ipv4(text) == ["203.0.113.0/24"]
    actual_format = "apnic|CN|ipv4|1.0.1.0|256|20110414|allocated"
    assert parse_apnic_cn_ipv4(actual_format) == ["1.0.1.0/24"]
