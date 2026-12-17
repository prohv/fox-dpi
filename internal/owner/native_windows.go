package owner

import (
	"context"
	"encoding/binary"
	"net/netip"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var tcpTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

func image(pid uint32, at time.Time) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var created, exit, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exit, &kernel, &user) != nil || created.Nanoseconds() > at.UnixNano() {
		return ""
	}
	var buf [1024]uint16
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	return filepath.Base(windows.UTF16ToString(buf[:n]))
}

func snapshot(ctx context.Context) table {
	out := table{}
	names := map[uint32]string{}
	for _, family := range []uintptr{windows.AF_INET, windows.AF_INET6} {
		var size uint32
		// TCP_TABLE_OWNER_PID_ALL. Windows UDP tables lack a remote endpoint.
		tcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, family, 5, 0)
		if size < 4 || size > 4<<20 {
			continue
		}
		buf := make([]byte, size)
		at := time.Now()
		result, _, _ := tcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, 5, 0)
		if result != 0 {
			continue
		}
		width, addr, port, peer, state := 24, 4, 8, 12, 0
		if family == windows.AF_INET6 {
			width, addr, port, peer, state = 56, 0, 20, 24, 48
		}
		count := binary.LittleEndian.Uint32(buf)
		if count > 32768 {
			return nil
		}
		for i := 0; i < int(count) && 4+(i+1)*width <= len(buf); i++ {
			if ctx.Err() != nil {
				return nil
			}
			row := buf[4+i*width:][:width]
			if binary.LittleEndian.Uint32(row[state:]) != 5 {
				continue
			}
			endpoint := func(offset int) netip.AddrPort {
				length := 4
				if family == windows.AF_INET6 {
					length = 16
				}
				ip, _ := netip.AddrFromSlice(row[offset : offset+length])
				return netip.AddrPortFrom(ip, binary.BigEndian.Uint16(row[offset+port-addr:]))
			}
			pid := binary.LittleEndian.Uint32(row[width-4:])
			name, ok := names[pid]
			if !ok {
				name = image(pid, at)
				names[pid] = name
			}
			out.add(endpoint(addr), endpoint(peer), 6, int(pid), name, at)
		}
	}
	return out
}
