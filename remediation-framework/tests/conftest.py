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


DYNAMODB_LOCAL_IMAGE = "amazon/dynamodb-local:2.6.1"


def _docker_unavailable() -> str | None:
    """Why DynamoDB Local cannot run here, or None when Docker is usable and the pinned image is present or pullable."""
    if not shutil.which("docker"):
        return "docker CLI not found"
    try:
        if subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode:
            return "docker daemon not reachable (docker info failed)"
        if subprocess.run(["docker", "image", "inspect", DYNAMODB_LOCAL_IMAGE], capture_output=True, timeout=20).returncode:
            if subprocess.run(["docker", "pull", DYNAMODB_LOCAL_IMAGE], capture_output=True, timeout=600).returncode:
                return f"cannot pull {DYNAMODB_LOCAL_IMAGE}"
    except subprocess.TimeoutExpired:
        return "docker timed out"
    return None


def _dynamodb_client(endpoint: str):
    import boto3
    from botocore.config import Config
    # dummy credentials for DynamoDB Local only, passed explicitly so no real AWS credentials are ever picked up
    return boto3.client(
        "dynamodb", endpoint_url=endpoint, region_name="us-east-1", aws_access_key_id="local", aws_secret_access_key="local",
        config=Config(retries={"max_attempts": 1}, connect_timeout=5, read_timeout=30),
    )


class DynamoLocal:
    """A running DynamoDB Local: `client` (dummy credentials), and `new_env()` creating a fresh, empty set of TABLES."""

    def __init__(self, endpoint: str):
        self.endpoint = endpoint
        self.client = _dynamodb_client(endpoint)
        self._n = 0

    def create_tables(self, env: str) -> None:
        from remediation.store.schema import TABLES, create_table_kwargs
        for t in TABLES.values():
            self.client.create_table(**create_table_kwargs(env, t))

    def new_env(self) -> str:
        self._n += 1
        env = f"t{self._n}"
        self.create_tables(env)
        return env

    def drop_env(self, env: str) -> None:
        from remediation.store.schema import TABLES, table_name
        for logical in TABLES:
            self.client.delete_table(TableName=table_name(env, logical))


@pytest.fixture(scope="session")
def dynamodb_local():
    """DynamoDB Local (pinned image) on a random port, with every table in TABLES created for env `local`.
    Skips (marker needs_docker) when Docker or the image is unavailable."""
    why = _docker_unavailable()
    if why:
        pytest.skip(f"needs_docker: DynamoDB Local unavailable ({why})")
    port = _free_port()
    name = f"arachne-ddb-test-{os.getpid()}-{port}"
    subprocess.run(
        ["docker", "run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1:{port}:8000", DYNAMODB_LOCAL_IMAGE, "-jar", "DynamoDBLocal.jar", "-inMemory"],
        check=True, capture_output=True, timeout=120,
    )
    try:
        local = DynamoLocal(f"http://127.0.0.1:{port}")
        deadline = time.monotonic() + 60
        while True:
            try:
                local.client.list_tables()
                break
            except Exception:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.25)
        local.create_tables("local")
        yield local
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60)


@pytest.fixture(params=["memory", pytest.param("dynamodb", marks=pytest.mark.needs_docker)])
def item_backend(request):
    """A factory of fresh, empty ItemStores, for the memory engine and for DynamoDB Local."""
    from remediation.store.schema import TABLES
    if request.param == "memory":
        from remediation.store.memory_items import MemoryItemStore
        gsis = {g: [f"{g}PK", f"{g}SK"] for g in TABLES["main"].gsis}
        yield lambda: MemoryItemStore(gsis)
        return
    from remediation.store.dynamo_items import DynamoItemStore
    local = request.getfixturevalue("dynamodb_local")
    envs: list[str] = []

    def make():
        envs.append(local.new_env())
        return DynamoItemStore(local.client, envs[-1])

    yield make
    for env in envs:
        local.drop_env(env)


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
