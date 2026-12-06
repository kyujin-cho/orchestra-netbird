package embed

import "io"

// CaptureOptions configures a packet capture session.
type CaptureOptions struct {
	// Output receives pcap-formatted data. Nil disables pcap output.
	Output io.Writer
	// TextOutput receives human-readable packet summaries. Nil disables text output.
	TextOutput io.Writer
	// Filter is a BPF-like filter expression (e.g. "host 10.0.0.1 and tcp port 443").
	// Empty captures all packets.
	Filter string
	// Verbose adds seq/ack, TTL, window, and total length to text output.
	Verbose bool
	// ASCII dumps transport payload as printable ASCII after each packet line.
	ASCII bool
}

// CaptureStats reports capture session counters.
type CaptureStats struct {
	Packets int64
	Bytes   int64
	Dropped int64
}

// StopCapture stops the active capture session if one is running.
func (c *Client) StopCapture() error {
	engine, err := c.getEngine()
	if err != nil {
		return err
	}
	return engine.SetCapture(nil)
}
