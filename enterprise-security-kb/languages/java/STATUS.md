# java: Tier 2 (experimental) - NOT tier 1

**Verification:** unit-level only

**What exists:** Maven: `pom.xml` parse (properties, direct deps), property/direct/dependencyManagement patching, `maven-metadata.xml` registry client, dependency:list and surefire parsers, 1 golden record (log4j-core). Missing `mvn` => gates UNVERIFIABLE.

**Not verified / not done:** `mvn` is not installed here and downloading it was blocked in this session, so NO Maven command has ever run; the end-to-end claim for tier 1 is therefore not made. Maven versions use an approximate comparator. Maven Central has no publish times (cooldown not enforceable).
