package kubeapi

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
)

// protoPrefix begins an object encoded as application/vnd.kubernetes.protobuf,
// ahead of a runtime.Unknown message.
const protoPrefix = "k8s\x00"

// maxProtoDepth bounds how deep messages nest; only a CRD's schema recurses.
const maxProtoDepth = 64

// protoValue is a field of a protobuf message as it travels.
type protoValue struct {
	bytes []byte // of a string or message
	n     uint64 // of a number
	num   int
}

// protoFields calls f with each field of the message raw.
func protoFields(raw []byte, f func(protoValue) error) error {
	varint := func() (uint64, error) {
		n, size := binary.Uvarint(raw)
		if size == 0 {
			return 0, io.ErrUnexpectedEOF
		}
		if size < 0 {
			return 0, errors.New("proto: integer overflow")
		}
		raw = raw[size:]
		return n, nil
	}
	for len(raw) > 0 {
		tag, err := varint()
		if err != nil {
			return err
		}
		v := protoValue{num: int(int32(tag >> 3))} //nolint:gosec // as generated decoders truncate it
		if v.num <= 0 {
			return fmt.Errorf("proto: illegal tag %d (wire type %d)", v.num, tag&7)
		}
		switch tag & 7 {
		case 0:
			if v.n, err = varint(); err != nil {
				return err
			}
		case 1:
			if len(raw) < 8 {
				return io.ErrUnexpectedEOF
			}
			v.n, raw = binary.LittleEndian.Uint64(raw), raw[8:]
		case 2:
			n, err := varint()
			if err != nil {
				return err
			}
			if n > uint64(len(raw)) {
				return io.ErrUnexpectedEOF
			}
			v.bytes, raw = raw[:n:n], raw[n:]
		case 5:
			if len(raw) < 4 {
				return io.ErrUnexpectedEOF
			}
			v.n, raw = uint64(binary.LittleEndian.Uint32(raw)), raw[4:]
		default:
			return fmt.Errorf("proto: illegal wireType %d", tag&7)
		}
		if err := f(v); err != nil {
			return err
		}
	}
	return nil
}

// protoEnvelope returns the apiVersion and kind of an encoded object, and the
// message that holds the rest of it.
func protoEnvelope(raw []byte) (gv, kind string, msg []byte, err error) {
	if len(raw) == 0 {
		return "", "", nil, errors.New("empty data")
	}
	body, ok := bytes.CutPrefix(raw, []byte(protoPrefix))
	if !ok {
		return "", "", nil, fmt.Errorf("provided data does not appear to be a protobuf message, expected prefix %v", []byte(protoPrefix))
	}
	if len(body) == 0 {
		return "", "", nil, errors.New("empty body")
	}
	err = protoFields(body, func(v protoValue) error {
		switch v.num {
		case 1:
			return protoFields(v.bytes, func(v protoValue) error {
				switch v.num {
				case 1:
					gv = string(v.bytes)
				case 2:
					kind = string(v.bytes)
				default:
				}
				return nil
			})
		case 2:
			msg = v.bytes
		default:
		}
		return nil
	})
	return gv, kind, msg, err
}

// fromProto adds to o the fields of the message raw, which encodes a t or the
// part of one whose field numbers begin with prefix.
func (s *schema) fromProto(o object, raw []byte, t *typ, prefix string, depth int) error {
	if depth > maxProtoDepth {
		return errors.New("proto: exceeded max recursion depth")
	}
	return protoFields(raw, func(v protoValue) error {
		number := prefix + strconv.Itoa(v.num)
		f, known := t.byNumber[number]
		switch {
		case !known:
			return nil
		case f == nil: // a message for what JSON has inline
			return s.fromProto(o, v.bytes, t, number+".", depth+1)
		case f.dict:
			m, _ := o[f.name].(object) //nolint:errcheck // nil at first
			if m == nil {
				m = object{}
				o[f.name] = m
			}
			var key string
			var val any
			err := protoFields(v.bytes, func(v protoValue) error {
				var err error
				switch v.num {
				case 1:
					key = string(v.bytes)
				case 2:
					val, err = s.protoSingle(v, f, depth+1)
				default:
				}
				return err
			})
			m[key] = val
			return err
		case f.list:
			list, _ := o[f.name].([]any) //nolint:errcheck // nil at first
			if v.bytes != nil && (f.kind == "int32" || f.kind == "int64") {
				for packed := v.bytes; len(packed) > 0; {
					n, size := binary.Uvarint(packed)
					if size <= 0 {
						return io.ErrUnexpectedEOF
					}
					list, packed = append(list, number64(n)), packed[size:]
				}
				o[f.name] = list
				return nil
			}
			val, err := s.protoSingle(v, f, depth)
			o[f.name] = append(list, val)
			return err
		default:
			val, err := s.protoSingle(v, f, depth)
			if val != nil {
				o[f.name] = val
			}
			return err
		}
	})
}

// number64 returns a number that protobuf has as a two's complement varint.
func number64(n uint64) json.Number {
	return number(int64(n)) //nolint:gosec // negative numbers are sent so
}

// protoSingle returns one value of f's kind as JSON has it; nil if it is unset.
func (s *schema) protoSingle(v protoValue, f *field, depth int) (any, error) {
	if t := s.types[f.kind]; t != nil {
		o := object{}
		return o, s.fromProto(o, v.bytes, t, "", depth+1)
	}
	// The kinds that are messages have at most a number and two strings.
	var nums [4]uint64
	var text [4][]byte
	small := func() error {
		return protoFields(v.bytes, func(v protoValue) error {
			if v.num < len(nums) {
				nums[v.num], text[v.num] = v.n, v.bytes
			}
			return nil
		})
	}
	switch f.kind {
	case "string":
		return strings.ToValidUTF8(string(v.bytes), "\uFFFD"), nil
	case "bytes":
		return base64.StdEncoding.EncodeToString(v.bytes), nil
	case "bool":
		return v.n != 0, nil
	case "int32", "int64":
		return number64(v.n), nil
	case "number":
		x := math.Float64frombits(v.n)
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return nil, fmt.Errorf("json: unsupported value: %v", x)
		}
		return json.Number(strconv.FormatFloat(x, 'g', -1, 64)), nil
	case "[]string": // the values of a map, each a message with items
		items := []any{}
		err := protoFields(v.bytes, func(v protoValue) error {
			items = append(items, strings.ToValidUTF8(string(v.bytes), "\uFFFD"))
			return nil
		})
		return items, err
	case "quantity":
		err := small()
		return string(text[1]), err
	case "time", "microtime":
		if err := small(); err != nil || len(v.bytes) == 0 {
			return nil, err
		}
		sec := int64(nums[1]) //nolint:gosec // negative numbers are sent so
		if sec < -62135596800 || sec > 253402300799 {
			return nil, errors.New("Time.MarshalJSON: year outside of range [0,9999]")
		}
		if f.kind == "time" {
			return stamp(time.Unix(sec, 0)), nil
		}
		return time.Unix(sec, int64(nums[2]%1e9)).UTC().Format("2006-01-02T15:04:05.000000Z07:00"), nil
	case "intstr":
		if err := small(); err != nil {
			return nil, err
		}
		if nums[1] == 1 {
			return string(text[3]), nil
		}
		return number64(nums[2]), nil
	default: // any: a message that holds JSON
		if err := small(); err != nil || len(text[1]) == 0 {
			return nil, err
		}
		val, err := decodeJSON(text[1])
		if err != nil {
			return nil, nil //nolint:nilerr // a CRD's schema has messages here, which are left out
		}
		return val, nil
	}
}
