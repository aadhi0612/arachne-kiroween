import app

def test_config():
    assert app.config("a: 1\nb: two") == {"a": "1", "b": "two"}

def test_port():
    assert app.port("port: 8080") == 8080

def test_empty():
    assert app.config("") == {}

def test_known_broken():
    assert False, 'pre-existing failure'
