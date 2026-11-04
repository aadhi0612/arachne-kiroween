"""Stubs only. No evidence in this repo that the agents handle these stacks; do not rely on them."""
from .base import Ecosystem


class _Stub(Ecosystem):
    maturity = "stub"
    def declared_deps(self, repo): raise NotImplementedError(f"{self.name}: stub, not implemented")


class MavenEcosystem(_Stub):
    name, osv_name, manifest_files, maturity = "maven", "Maven", ("pom.xml",), "stub (data only; golden set has 1 Maven record)"


class RustEcosystem(_Stub):
    name, osv_name, manifest_files, maturity = "cargo", "crates.io", ("Cargo.toml",), "experimental stub (untested)"


class PhpEcosystem(_Stub):
    name, osv_name, manifest_files, maturity = "composer", "Packagist", ("composer.json",), "experimental stub (untested)"
