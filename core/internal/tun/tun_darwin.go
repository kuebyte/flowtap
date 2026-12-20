package tun

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	sysProtoControl = 2
	utunOptIfname   = 2
	utunControlName = "com.apple.net.utun_control"
	ctlIOCGInfo     = 0xc0644e03 // _IOWR('N', 3, struct ctl_info)
	tunMTU          = 1500
	tunLocalIP      = "198.19.0.1"
	tunPeerIP       = "198.19.0.2"
)

// macOS <sys/kern_control.h> struct ctl_info { u_int32_t ctl_id; char ctl_name[96]; };
type ctlInfo struct {
	ID   uint32
	Name [96]byte
}

// Device 封装一个 macOS 原生 utun 虚拟网卡，仅承接 198.19.0.0/16 窄网段路由。
type Device struct {
	name string
	file *os.File
}

// OpenUTUN 创建并启用一个仅路由 198.19.0.0/16 的 macOS utun 设备（不触碰默认路由）。
func OpenUTUN() (*Device, error) {
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysProtoControl)
	if err != nil {
		return nil, fmt.Errorf("创建 utun socket 失败: %w", err)
	}

	var info ctlInfo
	copy(info.Name[:], utunControlName)
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(ctlIOCGInfo), uintptr(unsafe.Pointer(&info)))
	if errno != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("获取 utun control ID 失败: %w", errno)
	}

	// Unit=0 让内核自动分配下一个空闲 utunN，避免与 Clash/VPN 的 utun 冲突。
	sa := &unix.SockaddrCtl{
		ID:   info.ID,
		Unit: 0,
	}
	if err := unix.Connect(fd, sa); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("连接 utun 设备失败: %w", err)
	}

	ifName, err := unix.GetsockoptString(fd, sysProtoControl, utunOptIfname)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("读取 utun 网卡名失败: %w", err)
	}
	ifName = strings.TrimRight(ifName, "\x00")

	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("设置 utun 非阻塞失败: %w", err)
	}
	unix.CloseOnExec(fd)

	if err := configureUTUNInterface(ifName); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}

	return &Device{
		name: ifName,
		file: os.NewFile(uintptr(fd), ifName),
	}, nil
}

func configureUTUNInterface(ifName string) error {
	out, err := exec.Command(
		"/sbin/ifconfig", ifName, "inet", tunLocalIP, tunPeerIP,
		"netmask", "255.255.0.0", "mtu", fmt.Sprintf("%d", tunMTU), "up",
	).CombinedOutput()
	if err != nil {
		return fmt.Errorf("配置 %s 地址失败: %s (%w)", ifName, strings.TrimSpace(string(out)), err)
	}

	// 仅添加 198.19.0.0/16 窄路由，绝不接管默认路由，保证普通流量零损耗。
	_ = exec.Command("/sbin/route", "-n", "delete", "-net", FakeIPNetPrefix).Run()
	out, err = exec.Command("/sbin/route", "-n", "add", "-net", FakeIPNetPrefix, "-interface", ifName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("添加 %s 路由 %s 失败: %s (%w)", ifName, FakeIPNetPrefix, strings.TrimSpace(string(out)), err)
	}
	return nil
}

func (d *Device) Name() string {
	return d.name
}

// ReadPacket 从 macOS utun 读取单个原始 IPv4 数据包（自动剥离 4 字节协议族头）。
func (d *Device) ReadPacket(buf []byte) ([]byte, uint32, error) {
	n, err := d.file.Read(buf)
	if err != nil {
		return nil, 0, err
	}
	if n <= 4 {
		return nil, 0, nil
	}
	family := binary.BigEndian.Uint32(buf[:4])
	return buf[4:n], family, nil
}

// WriteIPv4 向 macOS utun 写回单个原始 IPv4 数据包（自动补全 AF_INET 4 字节头）。
func (d *Device) WriteIPv4(pkt []byte) error {
	frame := make([]byte, 4+len(pkt))
	binary.BigEndian.PutUint32(frame[:4], unix.AF_INET)
	copy(frame[4:], pkt)
	_, err := d.file.Write(frame)
	return err
}

func (d *Device) Close() error {
	if d.file == nil {
		return nil
	}
	_ = exec.Command("/sbin/route", "-n", "delete", "-net", FakeIPNetPrefix).Run()
	return d.file.Close()
}
