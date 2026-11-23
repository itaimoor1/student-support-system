"""Unit tests: each security helper is tested on its own, with no web request
and no database. If one of these fails, the fault is in that helper, not in
the routes or templates around it."""
import pytest

from support import security

pytestmark = pytest.mark.unit


# ------------------------------------------------------------- passwords ---
def test_password_rules_accept_a_long_unusual_password():
    assert security.validate_password("Correct-Horse-Battery-9", "student1") == []


@pytest.mark.parametrize("bad, reason", [
    ("short1", "at least 12"),             # too short
    ("x" * 129, "at most 128"),            # too long
    ("Password123", "too common"),         # on the block list (case-insensitive)
    ("my-student1-pass", "username"),      # contains the username
    ("abababababab", "repetitive"),        # fewer than 5 different characters
])
def test_password_rules_reject_weak_passwords(bad, reason):
    errors = security.validate_password(bad, "student1")
    assert any(reason in e for e in errors), errors


def test_generated_passwords_meet_the_policy_and_are_unique():
    passwords = {security.generate_password() for _ in range(20)}
    assert len(passwords) == 20
    assert all(security.validate_password(p) == [] for p in passwords)


# ------------------------------------------------------- text validation ---
def test_clean_text_trims_removes_control_characters_and_caps_length():
    assert security.clean_text("  hi\x00\x07 there \r\n", 50) == "hi there"
    assert security.clean_text("line1\nline2", 50) == "line1\nline2"   # newlines kept
    assert len(security.clean_text("a" * 500, 10)) == 11                # max + 1 so "too long" is detectable
    assert security.clean_text(None, 10) == ""


def test_case_form_validation():
    ok, data = security.validate_case_form(
        {"category": "Academic", "subject": "Extension", "description": "I need more time please."})
    assert ok == [] and data["subject"] == "Extension"
    errors, _ = security.validate_case_form({"category": "Hacking", "subject": "x", "description": "short"})
    assert len(errors) == 3   # bad category, short subject, short description


def test_new_user_validation():
    errors, data = security.validate_new_user({
        "username": "olly.officer", "full_name": "Olly Officer", "email": "olly@uni.example",
        "role": "officer", "student_id": "S123", "course": "BSc"})
    assert errors == []
    assert data["student_id"] is None and data["course"] is None   # staff never get student fields
    errors, _ = security.validate_new_user({
        "username": "<script>", "full_name": "A", "email": "not-an-email", "role": "superuser"})
    assert len(errors) == 4


# ------------------------------------------------------ upload checking ---
@pytest.mark.parametrize("ext, data, expected", [
    ("pdf", b"%PDF-1.4 ...", True),
    ("pdf", b"MZ\x90\x00 windows exe", False),       # an .exe renamed to .pdf
    ("png", b"\x89PNG\r\n\x1a\n....", True),
    ("jpg", b"\xff\xd8\xff\xe0....", True),
    ("jpg", b"%PDF-1.4", False),
    ("docx", b"PK\x03\x04....", True),
    ("txt", "plain text, ünïcode".encode(), True),
    ("txt", b"binary\x00data", False),
    ("txt", b"\xff\xfe\xfa not utf-8", False),
    ("exe", b"MZ\x90\x00", False),                   # unknown types are always refused
])
def test_magic_bytes_must_match_the_extension(ext, data, expected):
    assert security.content_matches_extension(ext, data) is expected
