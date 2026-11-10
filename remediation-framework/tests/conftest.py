import os, shutil, socket, subprocess, sys, tempfile, time, pathlib
import pytest

# metering refuses account-less jobs unless a non-prod profile is chosen explicitly (default is prod)
os.environ.setdefault("PROFILE", "test")

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "remediation-framework/src"))
KB = ROOT / "enterprise-security-kb"
FX = ROOT / "remediation-framework/fixtures"
from remediation.kbpaths import Repos
REPOS = Repos(KB)


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


@pytest.fixture(scope="session")
def pg_urls():
    """Real Postgres. Uses TEST_DATABASE_URL_OWNER/APP if set (CI service container), else a throwaway local cluster."""
    if os.environ.get("TEST_DATABASE_URL_OWNER"):
        yield os.environ["TEST_DATABASE_URL_OWNER"], os.environ["TEST_DATABASE_URL_APP"]; return
    bins = next((p for p in sorted(pathlib.Path("/usr/lib/postgresql").glob("*/bin"), reverse=True) if (p / "initdb").exists()), None)
    if not bins: pytest.skip("no postgres available (set TEST_DATABASE_URL_OWNER/APP)")
    d = pathlib.Path(tempfile.mkdtemp(prefix="pg-")); port = _free_port()
    subprocess.run([bins / "initdb", "-D", d / "data", "-U", "postgres", "--auth=trust", "-E", "UTF8"], check=True, capture_output=True)
    subprocess.run([bins / "pg_ctl", "-D", d / "data", "-o", f"-p {port} -k {d} -c listen_addresses=127.0.0.1", "-l", d / "log", "-w", "start"], check=True, capture_output=True)
    base = f"postgresql+psycopg://{{u}}@127.0.0.1:{port}/postgres"
    from sqlalchemy import create_engine, text
    e = create_engine(base.format(u="postgres"), isolation_level="AUTOCOMMIT")
    with e.connect() as c:
        c.execute(text("CREATE ROLE rem_owner LOGIN BYPASSRLS")); c.execute(text("CREATE ROLE rem_app LOGIN NOBYPASSRLS NOSUPERUSER"))
        c.execute(text("GRANT ALL ON SCHEMA public TO rem_owner")); c.execute(text("ALTER DATABASE postgres OWNER TO rem_owner"))
    e.dispose()
    yield base.format(u="rem_owner"), base.format(u="rem_app")
    subprocess.run([bins / "pg_ctl", "-D", d / "data", "-m", "immediate", "stop"], capture_output=True)
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture(scope="session")
def db(pg_urls):
    from remediation.db import migrate, Database
    migrate(pg_urls[0])
    return Database(pg_urls[1])


@pytest.fixture(scope="session")
def mirror():
    from remediation.mirror import Mirror
    with Mirror(FX / "packages") as m:
        yield m


@pytest.fixture(scope="session")
def store():
    from remediation.vulndb.store import VulnStore
    return VulnStore.load(KB)


@pytest.fixture()
def ctx(mirror, store):
    from remediation.pipeline import Ctx
    from remediation.registry import MirrorMetaClient
    from remediation.agents.llm import MockLLM
    return Ctx(store, MirrorMetaClient(mirror.url), mirror.url, KB, MockLLM(), approved_majors={"*"})
