package option

import (
	"encoding/json"
	"testing"
	"time"
)

func TestR52NaiveWindowOptions(t *testing.T) {
	var o NaiveOutboundOptions
	err := json.Unmarshal([]byte("{\"quic\":true,\"stream_receive_window\":2097152,\"connection_receive_window\":8388608,\"quic_session_receive_window\":4194304,\"connection_rotation_interval\":\"3m\"}"), &o)
	if err != nil {
		t.Fatal(err)
	}
	if o.StreamReceiveWindow.Value() != 2<<20 || o.ConnectionReceiveWindow.Value() != 8<<20 || o.QUICSessionReceiveWindow.Value() != 4<<20 || time.Duration(o.ConnectionRotationInterval) != 3*time.Minute {
		t.Fatal("window or rotation lost")
	}
}
