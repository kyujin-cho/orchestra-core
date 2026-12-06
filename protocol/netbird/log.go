//go:build with_netbird

package netbird

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"

	"github.com/sirupsen/logrus"
)

// NetBird logs through the process-global logrus logger. The endpoint sends
// logrus's own output to io.Discard (embed.Options.LogOutput) and forwards
// every entry through a hook to the logger of the endpoint that holds the
// process-global slot (see instance.go). The hook is installed once per
// process; with no owner, entries are dropped.
var logHookOnce sync.Once

func installLogHook() io.Writer {
	logHookOnce.Do(func() {
		logrus.AddHook(logHook{})
	})
	return io.Discard
}

type logHook struct{}

func (logHook) Levels() []logrus.Level {
	return logrus.AllLevels
}

// Fire maps NetBird's levels one step down for info and debug: NetBird logs
// every peer connection change at info, which is debug detail for sing-box.
// Errors and warnings keep their level.
func (logHook) Fire(entry *logrus.Entry) error {
	owner := instanceOwner.Load()
	if owner == nil {
		return nil
	}
	target := owner.logger
	message := formatEntry(entry)
	switch entry.Level {
	case logrus.PanicLevel, logrus.FatalLevel, logrus.ErrorLevel:
		target.Error(message)
	case logrus.WarnLevel:
		target.Warn(message)
	case logrus.InfoLevel:
		target.Debug(message)
	default:
		target.Trace(message)
	}
	return nil
}

func formatEntry(entry *logrus.Entry) string {
	message := strings.TrimRight(entry.Message, "\n")
	if len(entry.Data) == 0 {
		return message
	}
	keys := make([]string, 0, len(entry.Data))
	for key := range entry.Data {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var builder strings.Builder
	builder.WriteString(message)
	for _, key := range keys {
		builder.WriteString(" ")
		builder.WriteString(key)
		builder.WriteString("=")
		builder.WriteString(fmt.Sprint(entry.Data[key]))
	}
	return builder.String()
}
