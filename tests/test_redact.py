from guardgate import find_pii, redact_obj, redact_text


def test_masks_common_personal_data_and_secrets():
    text = ("Mail priya@example.com or call +91 98765 43210. Card 4111 1111 1111 1111. "
            "SSN 123-45-6789. Aadhaar 2345 6789 0123. key sk-ant-abcdefghijklmnopqrstu")
    out = redact_text(text)
    for secret in ("priya@example.com", "98765 43210", "4111 1111 1111 1111", "123-45-6789",
                   "2345 6789 0123", "sk-ant-abcdefghijklmnopqrstu"):
        assert secret not in out
    assert {"EMAIL", "CARD", "US_SSN", "API_KEY"} <= set(find_pii(text))


def test_leaves_ordinary_numbers_alone():
    text = "Transfer 2500.50 on 2026-12-14 to ACC-2002, invoice 1234567890123 (fails Luhn), order 42"
    assert redact_text(text) == text


def test_redacts_nested_structures():
    obj = {"to": ["a@b.io"], "meta": {"note": "ok", "n": 5}}
    assert redact_obj(obj) == {"to": ["[EMAIL]"], "meta": {"note": "ok", "n": 5}}
