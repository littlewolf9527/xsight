package action

// CappedBuffer keeps draining command output after the retained prefix is full.
type CappedBuffer struct {
	data      []byte
	Truncated bool
}

func NewCappedBuffer(limit int) *CappedBuffer {
	return &CappedBuffer{data: make([]byte, 0, limit)}
}

func (b *CappedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if remaining := cap(b.data) - len(b.data); n > remaining {
		b.Truncated = true
		p = p[:remaining]
	}
	b.data = append(b.data, p...)
	return n, nil
}

func (b *CappedBuffer) Bytes() []byte { return b.data }
