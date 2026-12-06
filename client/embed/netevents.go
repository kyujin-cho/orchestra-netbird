package embed

// Network change reporting. In netstack mode, which embed always uses unless
// NoUserspace is set, NetBird runs no network monitor of its own, and on iOS
// and Android the monitor is a stub. Without reports from the embedder, a
// switch between networks is only noticed when the old management, signal and
// relay connections time out, which takes tens of seconds. These methods feed
// the same network event handling NetBird's mobile SDKs use.
//
// They are meant for netstack mode. With Options.NoUserspace the handling is
// wired up only where the NetBird daemon would wire it up (its own network
// monitor runs, with advanced routing); there the reports join the monitor's,
// and elsewhere they have no effect.

// SetNetworkAvailable reports whether the OS has at least one usable network,
// e.g. from a path monitor's satisfied/unsatisfied state.
//
// While unavailable, the connect loop and the management, signal and relay
// reconnect loops suspend their attempts instead of retrying with nothing to
// dial over; losing the last network also closes the existing management,
// signal and relay connections. When availability returns, the loops resume
// immediately with a fresh backoff.
//
// The state belongs to the Client: it may be reported before Start, while
// Start is in progress, and after Stop, and it carries over to the next Start.
// A Start begun while the network is reported unavailable waits for it to
// become available, or for its context to expire. Every Client starts out
// available. Safe for concurrent use; it does not wait for network activity.
func (c *Client) SetNetworkAvailable(available bool) {
	if c == nil || c.netEvents == nil {
		return
	}
	c.netEvents.SetNetworkAvailable(available)
}

// NotifyNetworkChange reports that the OS switched networks, e.g. a new
// default interface after a Wi-Fi/cellular handoff or a wake from sleep. The
// management, signal and relay connections dialed before the change are
// marked stale and, after a short settle delay, closed, so their owners redial
// over the new network at once and the next reconnect attempt is quick. The
// engine, the WireGuard device and established peer tunnels are left alone.
//
// Calling it before Start or after Stop is a no-op apart from shortening the
// first retry of a reconnect that starts within the next few seconds. Safe for
// concurrent use; it returns without waiting for the sweep or the redials.
func (c *Client) NotifyNetworkChange() {
	if c == nil || c.netEvents == nil {
		return
	}
	c.netEvents.NotifyNetworkChange()
}
