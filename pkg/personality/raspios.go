package personality

// Raspios represents a Raspberry Pi OS 12 (Bookworm) 64-bit aarch64 personality.
type Raspios struct {
	NodeConfig NodeConfig
}

func (Raspios) Name() string {
	return "Raspberry Pi OS"
}

func (Raspios) Hints() string {
	return `Use Raspberry Pi OS 12 (Bookworm, 64-bit aarch64) on Raspberry Pi 5 Model B conventions: bash, apt/dpkg, vcgencmd, raspi-config, pinctrl, gpiodetect, rpi-eeprom-update, i2cdetect, /boot/firmware/config.txt, /etc/rpi-issue, and /proc/device-tree/model.`
}

func (Raspios) ShellPrompt() string {
	return ""
}

func (p Raspios) Arch() string {
	if p.NodeConfig.Arch != "" {
		return p.NodeConfig.Arch
	}
	return "aarch64"
}

func (p Raspios) Hostname() string {
	if p.NodeConfig.Hostname != "" {
		return p.NodeConfig.Hostname
	}
	return "raspberrypi"
}
