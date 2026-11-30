package console

import (
	"context"
	"net/http"
	"runtime"
	"sync"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/billingclock"
	"github.com/neodeskapp/neodesk/neodesk-server/console/goapi"
	"github.com/neodeskapp/neodesk/neodesk-server/console/kit"
	"github.com/neodeskapp/neodesk/neodesk-server/console/maintenance"
)

// newMaintenance makes the maintenance windows' service: the devices of a
// window are resolved as a fleet task's targets are, by the API server
// (POST /api/fleet/targets/resolve), and site:<id> by the sites; the
// times are read in the server's time zone from Settings, Time.
func (s *Server) newMaintenance(api *goapi.Client, lease func() bool) *maintenance.Service {
	d := s.deps
	resolver := maintenance.Resolver{
		Fleet: func(ctx context.Context, text string) ([]string, error) {
			resp, err := api.Post(ctx, "/fleet/targets/resolve", goapi.Body(map[string]any{"targets": text}))
			if err != nil {
				failed := goapi.AsError(err)
				if failed.Status() == http.StatusBadRequest {
					if body, ok := failed.Data().(*goapi.Object); ok {
						var names []string
						if list, ok := body.Get("names").([]any); ok {
							for _, n := range list {
								if name, ok := n.(string); ok {
									names = append(names, name)
								}
							}
						}
						if len(names) == 0 {
							names = []string{text}
						}
						return nil, &maintenance.UnknownError{Names: names}
					}
				}
				return nil, err
			}
			var out []string
			if body, ok := resp.Data().(*goapi.Object); ok {
				if list, ok := body.Get("devices").([]any); ok {
					for _, v := range list {
						if id, ok := v.(string); ok {
							out = append(out, id)
						}
					}
				}
			}
			return out, nil
		},
		Site: func(ctx context.Context, siteID string) ([]string, bool, error) {
			if d.Sites == nil || d.Sites.DB() == nil {
				return nil, false, nil
			}
			site, err := d.Sites.DB().GetSite(siteID)
			if err != nil || site == nil {
				return nil, false, nil
			}
			var out []string
			for _, dev := range d.Backend.GetAllDevices(ctx, goapi.DeviceFilters{}) {
				id := dev.Str("id")
				if ref := d.Sites.DeviceSite(id, dev.Str("ip")); ref != nil && ref.ID == siteID {
					out = append(out, id)
				}
			}
			return out, true, nil
		},
	}
	clock := billingclock.New(billingclock.Options{GoAPI: api, Linux: runtime.GOOS == "linux",
		EnvPath: s.cfg.EnvPath, Docker: s.cfg.Docker, Getenv: s.cfg.Getenv})
	var zoneMu sync.Mutex
	var zone *time.Location
	var zoneAt time.Time
	serverZone := func(ctx context.Context) *time.Location {
		zoneMu.Lock()
		defer zoneMu.Unlock()
		if zone != nil && time.Since(zoneAt) < time.Minute {
			return zone
		}
		zone, zoneAt = time.UTC, time.Now()
		if settings, err := clock.GetRuntimeClockSettings(ctx); err == nil && settings.BillingTimezone != "" {
			if z, err := time.LoadLocation(settings.BillingTimezone); err == nil {
				zone = z
			}
		}
		return zone
	}
	return maintenance.New(maintenance.Options{
		DB:      d.Store,
		Resolve: resolver.Resolve,
		Zone:    serverZone,
		Audit: func(ctx context.Context, action, details string) {
			if d.Audit != nil {
				_ = d.Audit.Write(ctx, 0, action, details, "")
			}
		},
		Logger: d.Log.Child("Maintenance"),
		Lease:  lease,
	})
}

// maintenanceLease is the lease name of the maintenance sweep: it runs
// with the alert sweep, on the instance that holds that lease.
const maintenanceLease = kit.LeaseAlertSweep
