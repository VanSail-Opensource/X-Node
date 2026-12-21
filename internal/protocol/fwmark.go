package protocol

// Fwmark high-byte allocations (bits 24..31). Callers must update via ApplyFwmark
// so user-defined Xray sockopt.mark bits outside the mask remain intact.
const (
	FwmarkMask             uint32 = 0xFF000000
	FwmarkFingerprintMask  uint32 = 0x0F000000
	FwmarkFingerprintShift        = 24
	FwmarkEIMNAT           uint32 = 0x10000000
	FwmarkEDT              uint32 = 0x20000000
	FwmarkAbuseIsolate     uint32 = 0x40000000
	FwmarkReserved         uint32 = 0x80000000

	FingerprintIDOff     uint32 = 0
	FingerprintIDWin11   uint32 = 1
	FingerprintIDMacOS   uint32 = 2
	FingerprintIDAndroid uint32 = 3
	FingerprintIDIOS     uint32 = 4

	// Bit 27 (within FwmarkFingerprintMask) marks cellular MSS mode.
	FwmarkFingerprintOSMask   uint32 = 0x07
	FwmarkFingerprintCellular uint32 = 0x08
)

// ApplyFwmark updates only the bits selected by mask.
func ApplyFwmark(current, mask, value uint32) uint32 {
	return (current &^ mask) | (value & mask)
}

// FingerprintProfileID maps a normalized profile string to its 4-bit fwmark ID
// (bits 0..2: OS ID, bit 3: cellular flag).
func FingerprintProfileID(profile string) uint32 {
	osName, cellular := SplitFingerprintProfile(profile)
	var id uint32
	switch osName {
	case FingerprintWin11:
		id = FingerprintIDWin11
	case FingerprintMacOS:
		id = FingerprintIDMacOS
	case FingerprintAndroid:
		id = FingerprintIDAndroid
	case FingerprintIOS:
		id = FingerprintIDIOS
	default:
		return FingerprintIDOff
	}
	if cellular {
		id |= FwmarkFingerprintCellular
	}
	return id
}

// FingerprintMarkValue returns the masked fwmark value for a profile.
func FingerprintMarkValue(profile string) uint32 {
	return FingerprintProfileID(profile) << FwmarkFingerprintShift
}
