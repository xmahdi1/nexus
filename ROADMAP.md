# Roadmap

Nexus already includes Linux/SSH management, container tools, opt-in integrations and backups. Development builds extend those with observed infrastructure views, scoped search and versioned reports. See [version compatibility in the installation guide](DEPLOYMENT.md#choose-an-installation-method) before choosing a release.

The next priorities are:

1. **Product readiness:** secure prebuilt installation, simple onboarding, user documentation and release compatibility. Public documentation hosting and another release remain explicit publication decisions.
2. **Finish the original infrastructure scope:** reconcile discovery/relationship coverage, remaining adapter-dependent resources and the limits of topology, search and generated reports. Observed data must retain source, freshness and uncertainty.
3. **Controlled operations:** build on existing approval, authorization, durable execution, cancellation and recovery mechanisms. Avoid replaying uncertain remote changes.
4. **Complete original V2 workflows:** improve supported automation and operational guidance, then add infrastructure as code for declaring infrastructure and exporting supported existing infrastructure. IaC is planned, not available today.
5. **Expanded hosting and cloud work:** application/runtime hosting and optional managed services follow the original V2 scope. They will not make self-hosting depend on a Nexus cloud account.

No completion dates or unsupported runtime/provider guarantees are implied. Detailed private implementation specifications are not public product capabilities. See [README](README.md#know-what-is-running) for implemented functionality and [CHANGELOG](CHANGELOG.md) for release status.
