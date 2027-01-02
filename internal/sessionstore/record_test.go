package sessionstore

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// Every field of a session survives the cache, one that is added later too.
func TestRecord_KeepsEveryField(t *testing.T) {
	var sess storage.UserSession
	v := reflect.ValueOf(&sess).Elem()
	at := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	for i := range v.NumField() {
		switch f := v.Field(i); f.Interface().(type) {
		case string:
			f.SetString("x")
		case bool:
			f.SetBool(true)
		case time.Time:
			f.Set(reflect.ValueOf(at))
		case *time.Time:
			f.Set(reflect.ValueOf(&at))
		default:
			t.Fatalf("no value for %s", v.Type().Field(i).Name)
		}
	}
	data, err := json.Marshal(toRecord(&sess))
	if err != nil {
		t.Fatal(err)
	}
	var r sessionRecord
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	if got := r.toSession(); !reflect.DeepEqual(*got, sess) {
		t.Errorf("got %+v\nwant %+v", *got, sess)
	}
}
