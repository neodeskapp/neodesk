package integrations

import (
	"context"

	"github.com/neodeskapp/neodesk/neodesk-server/console/devicefields"
)

// fieldViewer is what a target may see of the devices' fields. No target
// sees a restricted field, whoever set it up. A target of an organization
// sees the fields of the server and of its organization, so a device in
// two organizations doesn't hand it the other's; every other target sees
// the fields of the organizations the device is in (devicefields.Outside).
func fieldViewer(t *Target) *devicefields.Viewer {
	if t.ScopeType == ScopeOrganization {
		return &devicefields.Viewer{Orgs: map[string]bool{t.ScopeID: true}}
	}
	return devicefields.Outside
}

// FieldsFor is ev with its device's field values as the target may see
// them, read now. Sinks of other packages (the Wazuh target) call it as
// the webhooks and syslog targets do. An event without a device, a server without the fields
// service, or a device without values gives ev without fields.
func (s *Service) FieldsFor(ctx context.Context, t *Target, ev Event) Event {
	if ev.Device == nil {
		return ev
	}
	d := *ev.Device
	d.Fields = nil
	ev.Device = &d
	if d.ID == "" || s == nil || s.o.Fields == nil {
		return ev
	}
	svc := s.o.Fields()
	if svc == nil {
		return ev
	}
	values, _, err := svc.Values(ctx, fieldViewer(t), []string{d.ID})
	if err != nil {
		s.logError("Field values of "+d.ID+" for "+string(ev.Type)+":", err)
		return ev
	}
	if len(values[d.ID]) > 0 {
		d.Fields = values[d.ID]
	}
	return ev
}

// IncludeFileNames is the setting of a webhook or syslog target that sends
// the names of transferred files and their folder (session.file_transfer's
// path and file_name). File names are personal data: it is off unless set,
// and a notification channel never gets them.
const IncludeFileNames = "include_file_names"

// fileNamesFor is ev as a target may see it: a file transfer's path and
// file name are empty unless the target is a webhook or syslog target that
// switched IncludeFileNames on. The queue keeps them.
func fileNamesFor(t *Target, ev Event) Event {
	if ev.Type != SessionFileTransfer || ev.Data == nil {
		return ev
	}
	if (t.Kind == KindWebhook || t.Kind == KindSyslog) && t.Settings[IncludeFileNames] == true {
		return ev
	}
	data := make(map[string]any, len(ev.Data))
	for k, v := range ev.Data {
		data[k] = v
	}
	data["path"], data["file_name"] = "", ""
	ev.Data = data
	return ev
}
