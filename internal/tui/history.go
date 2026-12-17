package tui

import (
	"fmt"
	"fox-dpi/internal/history"
	tea "github.com/charmbracelet/bubbletea"
	"strings"
	"time"
)

type History struct {
	Rows                  []history.Row
	offset, height, width int
}

func (h History) Init() tea.Cmd { return nil }
func (h History) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch m := msg.(type) {
	case tea.WindowSizeMsg:
		h.height = m.Height
		h.width = m.Width
	case tea.KeyMsg:
		switch m.String() {
		case "q", "ctrl+c", "esc":
			return h, tea.Quit
		case "down", "j":
			h.offset++
		case "up", "k":
			h.offset--
		case "pgdown":
			h.offset += max(1, h.height-5)
		case "pgup":
			h.offset -= max(1, h.height-5)
		}
	}
	h.offset = max(0, min(h.offset, len(h.Rows)-1))
	return h, nil
}
func (h History) View() string {
	var out strings.Builder
	fmt.Fprintf(&out, "Fox DPI history   %d records   up/down  pgup/pgdown  q quit\n", len(h.Rows))
	for i := h.offset; i < min(len(h.Rows), h.offset+max(1, h.height-5)); i++ {
		r := h.Rows[i]
		line := fmt.Sprintf("%s  %q  %q:%d  %q  %q", r.Timestamp.UTC().Format(time.RFC3339), r.Details["process"], r.DstIP, r.DstPort, r.Host, r.Rule)
		if i == h.offset {
			fmt.Fprintf(&out, "  flow %q  first %q  src/dst bytes %q/%q\n", r.Details["flow_id"], r.Details["first_seen"], r.Details["src_bytes"], r.Details["dst_bytes"])
		}
		fmt.Fprintln(&out, truncate(line, max(10, h.width-2)))
	}
	return out.String()
}
