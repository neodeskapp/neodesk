// Package wazuh and the packages below it are how NeoDesk sends its
// events to Wazuh and reads alerts, agents and device state from it: the
// connections to Wazuh servers, a client per Wazuh version, the event
// target, the content pack and its installer, the agent sync and the
// alert poller.
//
// Package catalogue lists every event type and audit action with its
// Wazuh rule id offset, level, MITRE techniques, compliance tags and a
// sample, and the field table of the event NeoDesk sends. The content
// pack, the docs tables and the logtest vectors are generated from it.
//
// Only a version's client names a Wazuh endpoint or index, so Wazuh 5.0
// needs a second client and a second content pack, not a new design.
package wazuh
