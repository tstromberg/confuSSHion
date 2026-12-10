package windows11

type gpuAdapterSpec struct {
	Name          string
	ChipType      string
	DACType       string
	DriverVersion string
	DriverDate    string
	PNPDeviceID   string
	AdapterRAM    int64
	ResX          int
	ResY          int
	RefreshHz     int
	BPP           int
	ActiveDisplay bool
}

type monitorSpec struct {
	Name         string
	Manufacturer string
	ProductCode  string
	Serial       string
	PNPDeviceID  string
	Interface    string
	ResX         int
	ResY         int
	WidthCM      int
	HeightCM     int
}

type dimmSpec struct {
	Locator       string
	Manufacturer  string
	PartNumber    string
	SerialNumber  string
	MemoryType    string
	CapacityBytes int64
	SpeedMHz      int
	SMBIOSType    int
}

// HardwareProfile holds rich, self-consistent physical hardware specifications
// shared across WMIC, PowerShell CIM/PnP, Registry hardware keys, systeminfo,
// dxdiag, msinfo32, winmsd, and msd.
type HardwareProfile struct {
	BaseBoardMfg     string
	BaseBoardProduct string
	BaseBoardSerial  string
	BIOSVendor       string
	BIOSReleaseDate  string
	SystemSerial     string
	SystemUUID       string
	SocketName       string
	ProcessorID      string
	ProcLevel        string
	ProcRevision     string
	SoundDevice      string
	NICPNPDeviceID   string
	DirectXVersion   string
	Adapters         []gpuAdapterSpec
	Monitors         []monitorSpec
	DIMMs            []dimmSpec
	TotalRAMBytes    int64
	AvailRAMBytes    int64
	PageFileBytes    int64
	NICSpeedBps      int64
	ClockMHz         int
	LogicalProcs     int
	Sockets          int
	L2CacheKB        int
	L3CacheKB        int
}

func (f *Flavor) hw() *HardwareProfile {
	if f.HW != nil {
		return f.HW
	}
	return hwWin11()
}

func hwWin11() *HardwareProfile {
	return &HardwareProfile{
		Adapters: []gpuAdapterSpec{
			{
				Name:          "NVIDIA GeForce RTX 4090",
				ChipType:      "NVIDIA GeForce RTX 4090",
				DACType:       "Integrated RAMDAC",
				DriverVersion: "31.0.15.5222",
				DriverDate:    "20240411000000.000000-000",
				PNPDeviceID:   `PCI\VEN_10DE&DEV_2684&SUBSYS_40901462&REV_A1\4&19A4B2C0&0&0008`,
				AdapterRAM:    24 << 30,
				ResX:          3840,
				ResY:          2160,
				RefreshHz:     60,
				BPP:           32,
				ActiveDisplay: true,
			},
		},
		Monitors: []monitorSpec{
			{
				Name:         "Dell U2723QE (DisplayPort)",
				Manufacturer: "DEL",
				ProductCode:  "A1D2",
				Serial:       "4H9K2M3",
				PNPDeviceID:  `DISPLAY\DELA1D2\5&1A2B3C4D&0&UID4352`,
				Interface:    "DisplayPort",
				ResX:         3840,
				ResY:         2160,
				WidthCM:      60,
				HeightCM:     34,
			},
		},
		DIMMs: []dimmSpec{
			{
				Locator: "DIMMA2", Manufacturer: "Kingston", PartNumber: "KF556C36-16",
				SerialNumber: "8A41C209", MemoryType: "DDR5", CapacityBytes: 16 << 30, SpeedMHz: 5600, SMBIOSType: 34,
			},
			{
				Locator: "DIMMB2", Manufacturer: "Kingston", PartNumber: "KF556C36-16",
				SerialNumber: "8A41C20A", MemoryType: "DDR5", CapacityBytes: 16 << 30, SpeedMHz: 5600, SMBIOSType: 34,
			},
		},
		BaseBoardMfg:     "Micro-Star International Co., Ltd.",
		BaseBoardProduct: "MAG Z790 TOMAHAWK MAX WIFI (MS-7E25)",
		BaseBoardSerial:  "07E2511_N41E884210",
		BIOSVendor:       "American Megatrends International, LLC.",
		BIOSReleaseDate:  "20241112000000.000000+000",
		SystemSerial:     "MSI-WS2025-88412",
		SystemUUID:       "4C4C4544-004D-5310-8049-B7C04F374534",
		SocketName:       "U3E1 (LGA1700)",
		ProcessorID:      "BFEBFBFF000B0671",
		ProcLevel:        "6",
		ProcRevision:     "b701",
		SoundDevice:      "Realtek USB Audio / NVIDIA High Definition Audio",
		NICPNPDeviceID:   `PCI\VEN_10EC&DEV_8125&SUBSYS_7E251462&REV_05\4&2A10F3C8&0&00E0`,
		DirectXVersion:   "DirectX 12",
		TotalRAMBytes:    32 << 30,
		AvailRAMBytes:    24180 << 20,
		PageFileBytes:    4 << 30,
		NICSpeedBps:      2_500_000_000,
		ClockMHz:         3200,
		LogicalProcs:     32,
		Sockets:          1,
		L2CacheKB:        32768,
		L3CacheKB:        36864,
	}
}

func hwServer2022() *HardwareProfile {
	return &HardwareProfile{
		Adapters: []gpuAdapterSpec{
			{
				Name:          "Matrox G200eW3 (WinDDM)",
				ChipType:      "Matrox G200eW3",
				DACType:       "Integrated RAMDAC",
				DriverVersion: "4.6.0.4",
				DriverDate:    "20230519000000.000000-000",
				PNPDeviceID:   `PCI\VEN_102B&DEV_0536&SUBSYS_09111028&REV_04\4&31B2C90A&0&00E0`,
				AdapterRAM:    16 << 20,
				ResX:          1024,
				ResY:          768,
				RefreshHz:     60,
				BPP:           32,
				ActiveDisplay: false,
			},
		},
		Monitors: []monitorSpec{
			{
				Name:         "Generic Non-PnP Monitor (iDRAC Virtual Console)",
				Manufacturer: "Default",
				ProductCode:  "0000",
				Serial:       "",
				PNPDeviceID:  `DISPLAY\DEFAULT_MONITOR\4&31B2C90A&0&UID0`,
				Interface:    "VGA/iDRAC KVM",
				ResX:         1024,
				ResY:         768,
				WidthCM:      0,
				HeightCM:     0,
			},
		},
		DIMMs: []dimmSpec{
			{
				Locator: "A1", Manufacturer: "SK Hynix", PartNumber: "HMA82GR7DJR8N-XN",
				SerialNumber: "31A40911", MemoryType: "DDR4", CapacityBytes: 16 << 30, SpeedMHz: 3200, SMBIOSType: 26,
			},
			{
				Locator: "A2", Manufacturer: "SK Hynix", PartNumber: "HMA82GR7DJR8N-XN",
				SerialNumber: "31A40912", MemoryType: "DDR4", CapacityBytes: 16 << 30, SpeedMHz: 3200, SMBIOSType: 26,
			},
			{
				Locator: "A3", Manufacturer: "SK Hynix", PartNumber: "HMA82GR7DJR8N-XN",
				SerialNumber: "31A40913", MemoryType: "DDR4", CapacityBytes: 16 << 30, SpeedMHz: 3200, SMBIOSType: 26,
			},
			{
				Locator: "A4", Manufacturer: "SK Hynix", PartNumber: "HMA82GR7DJR8N-XN",
				SerialNumber: "31A40914", MemoryType: "DDR4", CapacityBytes: 16 << 30, SpeedMHz: 3200, SMBIOSType: 26,
			},
		},
		BaseBoardMfg:     "Dell Inc.",
		BaseBoardProduct: "0X8F2T",
		BaseBoardSerial:  ".4K9P2L3.CNFCW00381014A.",
		BIOSVendor:       "Dell Inc.",
		BIOSReleaseDate:  "20240119000000.000000+000",
		SystemSerial:     "4K9P2L3",
		SystemUUID:       "4C4C4544-004B-3910-8050-B4C04F324C33",
		SocketName:       "CPU1 (LGA4189)",
		ProcessorID:      "BFEBFBFF000606A6",
		ProcLevel:        "6",
		ProcRevision:     "6a06",
		SoundDevice:      "",
		NICPNPDeviceID:   `PCI\VEN_14E4&DEV_165F&SUBSYS_1F5B1028&REV_00\4&18B20F11&0&00E1`,
		DirectXVersion:   "DirectX 12",
		TotalRAMBytes:    64 << 30,
		AvailRAMBytes:    49812 << 20,
		PageFileBytes:    4 << 30,
		NICSpeedBps:      1_000_000_000,
		ClockMHz:         2400,
		LogicalProcs:     32,
		Sockets:          1,
		L2CacheKB:        20480,
		L3CacheKB:        24576,
	}
}

func hwServer2025() *HardwareProfile {
	return &HardwareProfile{
		Adapters: []gpuAdapterSpec{
			{
				Name:          "Matrox G200eH3 (HPE iLO)",
				ChipType:      "Matrox G200eH3",
				DACType:       "Integrated RAMDAC",
				DriverVersion: "4.8.0.2",
				DriverDate:    "20241108000000.000000-000",
				PNPDeviceID:   `PCI\VEN_102B&DEV_0538&SUBSYS_00E41590&REV_04\4&2C81E09A&0&00E0`,
				AdapterRAM:    16 << 20,
				ResX:          1024,
				ResY:          768,
				RefreshHz:     60,
				BPP:           32,
				ActiveDisplay: false,
			},
			{
				Name:          "NVIDIA L40S",
				ChipType:      "NVIDIA L40S (AD102)",
				DACType:       "Integrated RAMDAC",
				DriverVersion: "32.0.15.7012",
				DriverDate:    "20250219000000.000000-000",
				PNPDeviceID:   `PCI\VEN_10DE&DEV_26B5&SUBSYS_167A10DE&REV_A1\4&3B001F20&0&0018`,
				AdapterRAM:    48 << 30,
				ResX:          0,
				ResY:          0,
				RefreshHz:     0,
				BPP:           0,
				ActiveDisplay: false,
			},
		},
		Monitors: []monitorSpec{
			{
				Name:         "Generic Non-PnP Monitor (HPE iLO Virtual KVM)",
				Manufacturer: "Default",
				ProductCode:  "0000",
				Serial:       "",
				PNPDeviceID:  `DISPLAY\DEFAULT_MONITOR\4&2C81E09A&0&UID0`,
				Interface:    "VGA/iLO KVM",
				ResX:         1024,
				ResY:         768,
				WidthCM:      0,
				HeightCM:     0,
			},
		},
		DIMMs: []dimmSpec{
			{
				Locator: "PROC 1 DIMM 1", Manufacturer: "Micron", PartNumber: "MTC20F2085S1RC48BA1",
				SerialNumber: "44B910A1", MemoryType: "DDR5", CapacityBytes: 32 << 30, SpeedMHz: 4800, SMBIOSType: 34,
			},
			{
				Locator: "PROC 1 DIMM 4", Manufacturer: "Micron", PartNumber: "MTC20F2085S1RC48BA1",
				SerialNumber: "44B910A2", MemoryType: "DDR5", CapacityBytes: 32 << 30, SpeedMHz: 4800, SMBIOSType: 34,
			},
			{
				Locator: "PROC 1 DIMM 8", Manufacturer: "Micron", PartNumber: "MTC20F2085S1RC48BA1",
				SerialNumber: "44B910A3", MemoryType: "DDR5", CapacityBytes: 32 << 30, SpeedMHz: 4800, SMBIOSType: 34,
			},
			{
				Locator: "PROC 1 DIMM 12", Manufacturer: "Micron", PartNumber: "MTC20F2085S1RC48BA1",
				SerialNumber: "44B910A4", MemoryType: "DDR5", CapacityBytes: 32 << 30, SpeedMHz: 4800, SMBIOSType: 34,
			},
		},
		BaseBoardMfg:     "HPE",
		BaseBoardProduct: "ProLiant DL380 Gen11",
		BaseBoardSerial:  "P49821-B21-MXQ51204A8",
		BIOSVendor:       "HPE",
		BIOSReleaseDate:  "20250211000000.000000+000",
		SystemSerial:     "MXQ51204A8",
		SystemUUID:       "38353931-3130-4D58-5135-313230344138",
		SocketName:       "Proc 1 (LGA4677)",
		ProcessorID:      "BFEBFBFF000806F8",
		ProcLevel:        "6",
		ProcRevision:     "8f08",
		SoundDevice:      "",
		NICPNPDeviceID:   `PCI\VEN_8086&DEV_159B&SUBSYS_02F31590&REV_02\4&1A90C20E&0&0010`,
		DirectXVersion:   "DirectX 12",
		TotalRAMBytes:    128 << 30,
		AvailRAMBytes:    98420 << 20,
		PageFileBytes:    8 << 30,
		NICSpeedBps:      25_000_000_000,
		ClockMHz:         2100,
		LogicalProcs:     64,
		Sockets:          1,
		L2CacheKB:        65536,
		L3CacheKB:        61440,
	}
}

func hwWinXP() *HardwareProfile {
	return &HardwareProfile{
		Adapters: []gpuAdapterSpec{
			{
				Name:          "Intel(R) 82945G Express Chipset Family",
				ChipType:      "Intel(R) 82945G Express Chipset Controller",
				DACType:       "Internal",
				DriverVersion: "6.14.10.4926",
				DriverDate:    "20080215000000.000000-000",
				PNPDeviceID:   `PCI\VEN_8086&DEV_2772&SUBSYS_01AD1028&REV_02\3&172E68DD&0&10`,
				AdapterRAM:    128 << 20,
				ResX:          1280,
				ResY:          1024,
				RefreshHz:     60,
				BPP:           32,
				ActiveDisplay: true,
			},
		},
		Monitors: []monitorSpec{
			{
				Name:         "Dell 1707FP (Digital)",
				Manufacturer: "DEL",
				ProductCode:  "A017",
				Serial:       "KU78965G14L2",
				PNPDeviceID:  `DISPLAY\DELA017\4&1C4D2A01&0&10000080&00&02`,
				Interface:    "DVI",
				ResX:         1280,
				ResY:         1024,
				WidthCM:      34,
				HeightCM:     27,
			},
		},
		DIMMs: []dimmSpec{
			{
				Locator: "DIMM_1", Manufacturer: "Samsung", PartNumber: "M378T2953EZ3-CD5",
				SerialNumber: "61042A18", MemoryType: "DDR2", CapacityBytes: 1 << 30, SpeedMHz: 533, SMBIOSType: 21,
			},
			{
				Locator: "DIMM_2", Manufacturer: "Samsung", PartNumber: "M378T2953EZ3-CD5",
				SerialNumber: "61042A19", MemoryType: "DDR2", CapacityBytes: 1 << 30, SpeedMHz: 533, SMBIOSType: 21,
			},
		},
		BaseBoardMfg:     "Dell Inc.",
		BaseBoardProduct: "0FH884",
		BaseBoardSerial:  "..CN7082166L0142.",
		BIOSVendor:       "Dell Inc.",
		BIOSReleaseDate:  "20061130000000.000000+000",
		SystemSerial:     "7G4X2B1",
		SystemUUID:       "44454C4C-4700-1034-8058-B7C04F324231",
		SocketName:       "Microprocessor (LGA775)",
		ProcessorID:      "BFEBFBFF00000F43",
		ProcLevel:        "15",
		ProcRevision:     "0403",
		SoundDevice:      "SoundMAX Integrated Digital Audio",
		NICPNPDeviceID:   `PCI\VEN_14E4&DEV_1677&SUBSYS_01AD1028&REV_01\4&29E4B012&0&00E0`,
		DirectXVersion:   "DirectX 9.0c (4.09.0000.0904)",
		TotalRAMBytes:    2 << 30,
		AvailRAMBytes:    1284 << 20,
		PageFileBytes:    1536 << 20,
		NICSpeedBps:      1_000_000_000,
		ClockMHz:         2992,
		LogicalProcs:     2,
		Sockets:          1,
		L2CacheKB:        2048,
		L3CacheKB:        0,
	}
}

func hwWin311() *HardwareProfile {
	return &HardwareProfile{
		Adapters: []gpuAdapterSpec{
			{
				Name:          "Cirrus Logic GD5428 VGA",
				ChipType:      "CL-GD5428",
				DACType:       "Internal",
				DriverVersion: "3.11",
				DriverDate:    "19940315000000.000000-000",
				PNPDeviceID:   `ISA\CLG5428\0000`,
				AdapterRAM:    1 << 20,
				ResX:          800,
				ResY:          600,
				RefreshHz:     60,
				BPP:           8,
				ActiveDisplay: true,
			},
		},
		Monitors: []monitorSpec{
			{
				Name: "Compaq QVision 150 Color Monitor", Manufacturer: "CPQ", ProductCode: "0150",
				Interface: "VGA (DE-15)", ResX: 800, ResY: 600, WidthCM: 28, HeightCM: 21,
			},
		},
		DIMMs: []dimmSpec{
			{Locator: "SIMM 1", Manufacturer: "Compaq", MemoryType: "FPM", CapacityBytes: 4 << 20, SpeedMHz: 70},
			{Locator: "SIMM 2", Manufacturer: "Compaq", MemoryType: "FPM", CapacityBytes: 4 << 20, SpeedMHz: 70},
		},
		BaseBoardMfg:     "Compaq Computer Corporation",
		BaseBoardProduct: "Deskpro 4/66i System Board",
		BIOSVendor:       "Compaq",
		BIOSReleaseDate:  "19940618000000.000000+000",
		SystemSerial:     "6422HBF40192",
		SocketName:       "Socket 2",
		SoundDevice:      "Sound Blaster 16 (ISA IRQ 5)",
		TotalRAMBytes:    8 << 20,
		AvailRAMBytes:    5 << 20,
		NICSpeedBps:      10_000_000,
		ClockMHz:         66,
		LogicalProcs:     1,
		Sockets:          1,
	}
}

func hwWin95() *HardwareProfile {
	return &HardwareProfile{
		Adapters: []gpuAdapterSpec{
			{
				Name:          "S3 ViRGE/DX PCI (375/385)",
				ChipType:      "S3 ViRGE/DX (86C375)",
				DACType:       "S3 SDAC",
				DriverVersion: "4.10.01.2112",
				DriverDate:    "19960918000000.000000-000",
				PNPDeviceID:   `PCI\VEN_5333&DEV_8A01&SUBSYS_00000000&REV_01\BUS_00&DEV_0B&FUNC_00`,
				AdapterRAM:    2 << 20,
				ResX:          1024,
				ResY:          768,
				RefreshHz:     75,
				BPP:           16,
				ActiveDisplay: true,
			},
		},
		Monitors: []monitorSpec{
			{
				Name: "Gateway 2000 Vivitron 17", Manufacturer: "GWY", ProductCode: "0017",
				PNPDeviceID: `DISPLAY\GWY0017\0000`, Interface: "VGA (DE-15)", ResX: 1024, ResY: 768, WidthCM: 32, HeightCM: 24,
			},
		},
		DIMMs: []dimmSpec{
			{Locator: "SIMM Bank 0", Manufacturer: "Micron", MemoryType: "EDO", CapacityBytes: 16 << 20, SpeedMHz: 60},
			{Locator: "SIMM Bank 1", Manufacturer: "Micron", MemoryType: "EDO", CapacityBytes: 16 << 20, SpeedMHz: 60},
		},
		BaseBoardMfg:     "Intel Corporation",
		BaseBoardProduct: "430VX (Thor) PCIset",
		BIOSVendor:       "American Megatrends Inc.",
		BIOSReleaseDate:  "19960821000000.000000+000",
		SystemSerial:     "0006148921",
		SocketName:       "Socket 7",
		SoundDevice:      "Ensoniq SoundscapeVIVO 90",
		NICPNPDeviceID:   `PCI\VEN_8086&DEV_1229&SUBSYS_00018086&REV_01\BUS_00&DEV_0D&FUNC_00`,
		DirectXVersion:   "DirectX 5.0 (4.05.00.0155)",
		TotalRAMBytes:    32 << 20,
		AvailRAMBytes:    19 << 20,
		NICSpeedBps:      100_000_000,
		ClockMHz:         166,
		LogicalProcs:     1,
		Sockets:          1,
	}
}

func hwWinNT351() *HardwareProfile {
	return &HardwareProfile{
		Adapters: []gpuAdapterSpec{
			{
				Name:          "Cirrus Logic 5434 PCI",
				ChipType:      "CL-GD5434",
				DACType:       "Internal",
				DriverVersion: "3.51.1057",
				DriverDate:    "19960515000000.000000-000",
				PNPDeviceID:   `PCI\VEN_1013&DEV_00A8&SUBSYS_00000000&REV_00\0000`,
				AdapterRAM:    2 << 20,
				ResX:          800,
				ResY:          600,
				RefreshHz:     60,
				BPP:           16,
				ActiveDisplay: false,
			},
		},
		Monitors: []monitorSpec{
			{
				Name: "Default Monitor (Server Rack KVM)", Manufacturer: "Default", ProductCode: "0000",
				PNPDeviceID: `DISPLAY\DEFAULT_MONITOR\0000`, Interface: "VGA", ResX: 800, ResY: 600,
			},
		},
		DIMMs: []dimmSpec{
			{Locator: "SLOT 1", Manufacturer: "Compaq", MemoryType: "EDO ECC", CapacityBytes: 32 << 20, SpeedMHz: 60},
			{Locator: "SLOT 2", Manufacturer: "Compaq", MemoryType: "EDO ECC", CapacityBytes: 32 << 20, SpeedMHz: 60},
		},
		BaseBoardMfg:     "Compaq Computer Corporation",
		BaseBoardProduct: "ProLiant 1500 System Board",
		BIOSVendor:       "Compaq",
		BIOSReleaseDate:  "19960712000000.000000+000",
		SystemSerial:     "D628HNP20411",
		SocketName:       "Socket 8 (Dual)",
		ProcessorID:      "0000061700000617",
		ProcLevel:        "6",
		ProcRevision:     "0107",
		NICPNPDeviceID:   `PCI\VEN_10B7&DEV_9050&SUBSYS_00000000&REV_00\0000`,
		TotalRAMBytes:    64 << 20,
		AvailRAMBytes:    38 << 20,
		PageFileBytes:    64 << 20,
		NICSpeedBps:      100_000_000,
		ClockMHz:         200,
		LogicalProcs:     2,
		Sockets:          2,
		L2CacheKB:        256,
	}
}

func hwWinNT40() *HardwareProfile {
	return &HardwareProfile{
		Adapters: []gpuAdapterSpec{
			{
				Name:          "ATI 3D Rage IIC PCI",
				ChipType:      "ATI 3D RAGE IIC (215GT2CB33)",
				DACType:       "Internal DAC (230MHz)",
				DriverVersion: "4.00.1381",
				DriverDate:    "19990812000000.000000-000",
				PNPDeviceID:   `PCI\VEN_1002&DEV_4756&SUBSYS_00000000&REV_7A\0000`,
				AdapterRAM:    4 << 20,
				ResX:          1024,
				ResY:          768,
				RefreshHz:     60,
				BPP:           16,
				ActiveDisplay: false,
			},
		},
		Monitors: []monitorSpec{
			{
				Name: "Default Monitor (Server Rack KVM)", Manufacturer: "Default", ProductCode: "0000",
				PNPDeviceID: `DISPLAY\DEFAULT_MONITOR\0000`, Interface: "VGA", ResX: 1024, ResY: 768,
			},
		},
		DIMMs: []dimmSpec{
			{Locator: "DIMM1", Manufacturer: "Micron", MemoryType: "SDRAM ECC", CapacityBytes: 128 << 20, SpeedMHz: 100},
			{Locator: "DIMM2", Manufacturer: "Micron", MemoryType: "SDRAM ECC", CapacityBytes: 128 << 20, SpeedMHz: 100},
		},
		BaseBoardMfg:     "Dell Computer Corporation",
		BaseBoardProduct: "PowerEdge 2300 (440BX)",
		BIOSVendor:       "Phoenix Technologies Ltd.",
		BIOSReleaseDate:  "19991102000000.000000+000",
		SystemSerial:     "9P4R2",
		SocketName:       "Slot 1 (Dual)",
		ProcessorID:      "0000065200000652",
		ProcLevel:        "6",
		ProcRevision:     "0502",
		NICPNPDeviceID:   `PCI\VEN_8086&DEV_1229&SUBSYS_00098086&REV_05\0000`,
		TotalRAMBytes:    256 << 20,
		AvailRAMBytes:    174 << 20,
		PageFileBytes:    256 << 20,
		NICSpeedBps:      100_000_000,
		ClockMHz:         448,
		LogicalProcs:     2,
		Sockets:          2,
		L2CacheKB:        512,
	}
}
