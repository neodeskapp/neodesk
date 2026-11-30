// Package devicefields keeps the fields an admin defines for devices and
// each device's values of them: a customer, a contract number, a
// location, an asset number or a warranty date.
//
// A field (table device_field_defs) belongs to the whole server or to one
// organization. A field of an organization applies only to the devices
// of that organization (org_devices), and only the organization's members
// and the server-level roles see it. A restricted field is seen only by
// accounts with the permission device.fields_restricted; its values never
// leave the server for anyone else: not in an answer, a filter, a report,
// an export, an event or the audit log.
//
// Values (table device_field_values) are kept in a stored form (Value)
// beside a number (value_num) that filters and sorting compare: a number
// as itself, a date as its days since 1970, yes/no as 1 or 0. A device
// without a stored value has the field's default value, if it has one.
//
// The routes are in console/routes/devicefields; this package has no HTTP.
package devicefields
