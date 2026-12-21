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
)

// ApplyFwmark updates only the bits selected by mask.
func ApplyFwmark(current, mask, value uint32) uint32 {
	return (current &^ mask) | (value & mask)
}

// FingerprintProfileID maps a normalized profile string to its 4-bit fwmark ID.
func FingerprintProfileID(profile string) uint32 {
	switch profile {
	case FingerprintWin11:
		return FingerprintIDWin11
	case FingerprintMacOS:
		return FingerprintIDMacOS
	case FingerprintAndroidCellular:
		return FingerprintIDAndroid
	default:
		return FingerprintIDOff
	}
}

// FingerprintMarkValue returns the masked fwmark value for a profile.
func FingerprintMarkValue(profile string) uint32 {
	return FingerprintProfileID(profile) << FwmarkFingerprintShift
}
