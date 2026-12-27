package xfer

import (
	"fmt"
	"strconv"
	"time"
)

// CurlProgress formats the final progress meter for a curl download.
func CurlProgress(size int, elapsed time.Duration) string {
	rate := int(float64(size) / max(elapsed, time.Millisecond).Seconds())
	if rate <= 0 {
		rate = size
	}
	spent := "--:--:--"
	if secs := int(elapsed.Seconds()); secs > 0 {
		spent = fmt.Sprintf("%02d:%02d:%02d", secs/3600, secs/60%60, secs%60)
	}
	body, speed := formatCurlSize(size), formatCurlSize(rate)
	return "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n" +
		"                                 Dload  Upload   Total   Spent    Left  Speed\n" +
		fmt.Sprintf("100 %5s  100 %5s    0     0  %6s      0 %s %s --:--:-- %6s\n", body, body, speed, spent, spent, speed)
}

func formatCurlSize(n int) string {
	switch {
	case n >= 1024*1024:
		return strconv.Itoa(n/(1024*1024)) + "M"
	case n >= 100000:
		return strconv.Itoa(n/1024) + "k"
	default:
		return strconv.Itoa(n)
	}
}
