package recordings

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
)

type pieceRef struct {
	pos, length int64
}

// Reader reads a recording as the file a player gets: the head (when
// there is one) in place of the bytes it replaces, then the pieces. It
// reads only the pieces a read needs and keeps the last one, so
// http.ServeContent can answer byte ranges and a player can seek.
type Reader struct {
	ctx    context.Context
	s      *Service
	r      *Recording
	st     Storage
	pieces []pieceRef
	head   []byte
	size   int64
	off    int64

	cached    int64 // pos of the cached piece, -1 for none
	cachedRaw []byte
}

// Open returns a Reader of the recording as it is now.
func (s *Service) Open(ctx context.Context, r *Recording) (*Reader, error) {
	st, err := s.storageOf(ctx, r)
	if err != nil {
		return nil, ErrStorageUnreachable
	}
	rows, err := s.db.Query(ctx, `SELECT pos, length FROM recording_pieces WHERE recording_id = ? ORDER BY pos`, r.ID)
	if err != nil {
		return nil, fmt.Errorf("recordings: pieces: %w", err)
	}
	defer rows.Close()
	rd := &Reader{ctx: ctx, s: s, r: r, st: st, cached: -1}
	var next int64
	for rows.Next() {
		var p pieceRef
		if err := rows.Scan(&p.pos, &p.length); err != nil {
			return nil, err
		}
		if p.pos != next {
			break // a gap: the file ends before it
		}
		rd.pieces = append(rd.pieces, p)
		next = p.pos + p.length
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rd.size = next
	// The first piece is opened now, so that a recording whose pieces are
	// gone or were sealed with another key is refused before the answer
	// starts, not halfway through it (#666)
	if len(rd.pieces) > 0 {
		if _, _, err := rd.pieceAt(rd.pieces[0].pos); err != nil {
			if errors.Is(err, ErrWrongKey) || errors.Is(err, ErrNoObject) {
				return nil, ErrUnreadable
			}
			return nil, err
		}
	}
	if r.headLen > 0 && r.headReplaces <= next {
		raw, err := st.Get(ctx, headName(r.ID))
		if err == nil {
			if head, err := s.open(r, headName(r.ID), raw); err == nil {
				rd.head = head
				rd.size = int64(len(head)) + next - r.headReplaces
			}
		}
	}
	return rd, nil
}

// Size is the length of the file.
func (rd *Reader) Size() int64 { return rd.size }

// Seek sets where the next Read starts.
func (rd *Reader) Seek(offset int64, whence int) (int64, error) {
	var abs int64
	switch whence {
	case io.SeekStart:
		abs = offset
	case io.SeekCurrent:
		abs = rd.off + offset
	case io.SeekEnd:
		abs = rd.size + offset
	default:
		return 0, errors.New("recordings: bad whence")
	}
	if abs < 0 {
		return 0, errors.New("recordings: seek before the start")
	}
	rd.off = abs
	return abs, nil
}

// Read reads from where the last read or seek left off.
func (rd *Reader) Read(p []byte) (int, error) {
	if rd.off >= rd.size {
		return 0, io.EOF
	}
	n, err := rd.ReadAt(p, rd.off)
	rd.off += int64(n)
	if err == io.EOF && n > 0 {
		err = nil
	}
	return n, err
}

// ReadAt reads len(p) bytes from off.
func (rd *Reader) ReadAt(p []byte, off int64) (int, error) {
	total := 0
	for total < len(p) {
		at := off + int64(total)
		if at >= rd.size {
			return total, io.EOF
		}
		var chunk []byte
		if rd.head != nil && at < int64(len(rd.head)) {
			chunk = rd.head[at:]
		} else {
			plain := at
			if rd.head != nil {
				plain = at - int64(len(rd.head)) + rd.r.headReplaces
			}
			data, start, err := rd.pieceAt(plain)
			if err != nil {
				return total, err
			}
			chunk = data[plain-start:]
		}
		n := copy(p[total:], chunk)
		total += n
	}
	return total, nil
}

// pieceAt answers the piece that holds the byte at pos, and where it
// starts.
func (rd *Reader) pieceAt(pos int64) ([]byte, int64, error) {
	i := sort.Search(len(rd.pieces), func(i int) bool { return rd.pieces[i].pos+rd.pieces[i].length > pos })
	if i == len(rd.pieces) {
		return nil, 0, io.ErrUnexpectedEOF
	}
	p := rd.pieces[i]
	if rd.cached == p.pos {
		return rd.cachedRaw, p.pos, nil
	}
	name := pieceName(rd.r.ID, p.pos)
	stored, err := rd.st.Get(rd.ctx, name)
	if err != nil {
		return nil, 0, fmt.Errorf("recordings: read piece %d: %w", p.pos, err)
	}
	plain, err := rd.s.open(rd.r, name, stored)
	if err != nil {
		return nil, 0, err
	}
	if int64(len(plain)) != p.length {
		return nil, 0, fmt.Errorf("recordings: piece %d has %d bytes, the list says %d", p.pos, len(plain), p.length)
	}
	rd.cached, rd.cachedRaw = p.pos, plain
	return plain, p.pos, nil
}
