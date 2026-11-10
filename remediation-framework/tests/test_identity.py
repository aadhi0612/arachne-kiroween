from remediation.accounts.identity import identity_key_hash, is_disposable, normalise_email


def test_gmail_dots_and_plus_stripped():
    assert normalise_email("Jo.Hn+x@Gmail.com") == "john@gmail.com"


def test_googlemail_mapped_to_gmail():
    assert normalise_email("a@googlemail.com") == "a@gmail.com"
    assert normalise_email("A.B+t@GoogleMail.com") == "ab@gmail.com"


def test_non_gmail_dots_preserved_plus_stripped():
    assert normalise_email("Jo.Hn+x@Example.com") == "jo.hn@example.com"


def test_whitespace_trimmed():
    assert normalise_email("  Foo@Example.com ") == "foo@example.com"


def test_disposable_detected():
    assert is_disposable("x@mailinator.com")
    assert is_disposable("X@MailInator.COM")
    assert is_disposable("x+tag@yopmail.com")


def test_regular_domains_not_disposable():
    assert not is_disposable("x@gmail.com")
    assert not is_disposable("x@example.com")
    assert not is_disposable("not-an-email")


def test_hash_stable_and_salt_sensitive():
    h1 = identity_key_hash("github", "123", "a@b.io", b"salt1")
    assert h1 == identity_key_hash("github", "123", "a@b.io", b"salt1")
    assert h1 != identity_key_hash("github", "123", "a@b.io", b"salt2")
    assert h1 != identity_key_hash("github", "124", "a@b.io", b"salt1")
    assert len(h1) == 64 and int(h1, 16) >= 0


def test_hash_fields_not_ambiguous():
    assert identity_key_hash("a", "bc", "d", b"s") != identity_key_hash("ab", "c", "d", b"s")
