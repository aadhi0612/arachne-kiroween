# dotnet: Tier 1 (nuget), when the major bump is approved

**Verified:** Real dotnet SDK 8 in Docker: both testbed cases pass all five gates when the Newtonsoft.Json 12->13 major bump is approved (`--approve-majors`); by default they stop at needs_approval.

**Not verified / not done:** net6.0 test projects run via DOTNET_ROLL_FORWARD=Major on the SDK 8 image. No PR opened for .NET.

See [docs/testbed.md](../../../docs/testbed.md) for the run, the table and the PR links.
