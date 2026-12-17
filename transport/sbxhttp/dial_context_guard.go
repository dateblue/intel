package sbxhttp

import "context"

// Only pending H2 requests inherit dial cancellation. The publish race
// decides ownership. The caller detaches this callback on RoundTrip return.
func cancelPendingDial(ctx context.Context, conn *clientConn) func() bool {
	return context.AfterFunc(ctx, func() {
		if conn.publish(nil, ctx.Err()) {
			_ = conn.Close()
		}
	})
}
