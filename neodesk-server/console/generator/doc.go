// Package generator is the NeoDesk Companion generator of the console: the
// profiles of support bundles and their records, the client builder that
// compiles the client from source in embedded mode, and the build queue
// with its worker. It does what services/agentBundleService.js,
// agentBundleConnection.js (through package serverinfo),
// clientBuilderService.js, localClientBuilder.js, clientTemplateWorker.js,
// customTxtBuilder.js and lib/generatorBuildTypes.js did, with the same
// files below the data folder and the same rows.
//
// The services are one package because they call each other in a circle
// (the builder queues through the worker, the worker builds through the
// builder), and they share the JavaScript value rules of jsvalue.go: the
// bytes of a stored profile, its hash and a signed custom.txt are what
// clients in the field check.
//
// Branded Companions are built in embedded mode only
// (NEODESK_CLIENT_GENERATOR_MODE=embedded): what the build provider made
// with the signed configuration compiled in, checked against its manifest
// and copied as neodesk-companion-<first 12 of the hash>-<platform>-<arch>
// (neodesk-support-... for builds from before the rename). Without
// embedded mode the generator builds nothing and every build request
// answers embedded_builds_required; computers get the NeoDesk Companion
// with its install file instead. The download mode, which put a signed
// custom.txt beside a portable template of the official client, is gone:
// the official client trusts no console's signing key, so no such build
// ever reached its server.
//
// Tools (git, the build tools) run through a Runner, GitHub is reached
// through Options.HTTP, so tests need neither.
package generator
