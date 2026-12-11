package router

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

func (r *Router) HandleTCP(ctx context.Context, meta core.Metadata, conn net.Conn) {
	defer conn.Close()

	if !r.checkSourceIPBlock(meta) {
		return
	}
	if !r.allowOnlineIP(meta, "tcp") {
		return
	}

	maxUI, upBucket, downBucket := r.loadUserLimits(meta.UserID, meta.Inbound)
	releaseSlot, ok, reason := r.tryAcquireSlotForInbound(false, meta.UserID, meta.Inbound, maxUI)
	if !ok {
		if reason == "user_inbound" {
			r.log.Debug("router tcp user inbound conn limit reached, rejecting",
				"inbound", meta.Inbound, "user_id", meta.UserID, "max_conns", maxUI, "dst", meta.Destination.String())
		} else {
			r.log.Warn("router tcp connection limit reached, rejecting",
				"inbound", meta.Inbound, "user_id", meta.UserID, "dst", meta.Destination.String())
		}
		return
	}
	defer releaseSlot()

	cr := r.compiled.Load()
	ar := r.accessRules.Load()
	origHostIP, origIsIP := destIP(meta.Destination)

	prefix, sniffedProto, sniffedDomain, sniffErr := r.sniffTCP(conn, cr, ar, &meta, origIsIP)
	if sniffErr != nil {
		return
	}

	matchedRuleID, matchedRuleAction, blocked := r.evalTCPAccessRules(ar, meta, origHostIP, origIsIP, sniffedProto, sniffedDomain)
	if blocked {
		return
	}

	outTag := wire.OutboundTagDirect
	var ruleID int64
	if cr != nil {
		outTag, ruleID = cr.Match(ctx, MatchInput{
			Inbound:       meta.Inbound,
			UserID:        meta.UserID,
			Network:       "tcp",
			Destination:   meta.Destination,
			SniffedProto:  sniffedProto,
			SniffedDomain: sniffedDomain,
		})
		r.recordRuleHit(ruleID)
	}

	if outTag == wire.OutboundTagBlock {
		r.log.Debug("route tcp blocked",
			"inbound", meta.Inbound,
			"user_id", meta.UserID,
			"dst", meta.Destination.String(),
			"rule_id", ruleID,
			"proto", sniffedProto,
		)
		return
	}

	ob, release, ok := r.acquireOutbound(outTag)
	if !ok || ob == nil {
		r.log.Warn("route tcp outbound missing (no fallback)",
			"outbound", outTag,
			"dst", meta.Destination.String(),
		)
		return
	}
	defer release()

	remote, err := ob.DialTCP(ctx, meta.Destination)
	if err != nil {
		r.log.Debug("route tcp dial failed",
			"inbound", meta.Inbound,
			"user_id", meta.UserID,
			"outbound", outTag,
			"dst", meta.Destination.String(),
			"err", err,
		)
		return
	}
	defer remote.Close()

	connCtx, cancelConn := context.WithCancel(ctx)
	defer cancelConn()

	closeBoth := func() error {
		cancelConn()
		_ = conn.Close()
		_ = remote.Close()
		return nil
	}
	entry := r.tracker.Register(meta, closeBoth)
	resolvedDestIP := origHostIP
	if resolvedDestIP == "" && remote != nil {
		if ta, ok := remote.RemoteAddr().(*net.TCPAddr); ok && ta != nil && ta.IP != nil {
			if a, ok := netip.AddrFromSlice(ta.IP); ok {
				resolvedDestIP = a.Unmap().String()
			}
		}
	}
	var updatedDest string
	if origIsIP && sniffedDomain != "" {
		updatedDest = net.JoinHostPort(sniffedDomain, strconv.Itoa(int(meta.Destination.Port)))
	}
	r.tracker.UpdateMeta(entry.ID, resolvedDestIP, matchedRuleID, matchedRuleAction, updatedDest)
	defer r.tracker.Unregister(entry.ID)

	outCounter, relOutCounter := r.acquireOutboundCounter(outTag)
	defer relOutCounter()

	r.relayTCP(connCtx, conn, remote, meta, entry, outCounter, upBucket, downBucket, prefix, closeBoth)
}

func (r *Router) sniffTCP(
	conn net.Conn,
	cr *CompiledRouter,
	ar *CompiledAccessRules,
	meta *core.Metadata,
	origIsIP bool,
) (prefix []byte, sniffedProto, sniffedDomain string, err error) {
	needSniff := cr != nil && cr.NeedsSniff(meta.Destination)
	auditSniff := !needSniff && ((origIsIP && r.isAccessLogEnabled(meta.Inbound)) || (ar != nil && ar.NeedsSniffForDest(origIsIP)))
	if !needSniff && !auditSniff {
		return nil, "", "", nil
	}
	timeout := 150 * time.Millisecond
	if needSniff && cr.Sniffing().TimeoutMs > 0 {
		timeout = time.Duration(cr.Sniffing().TimeoutMs) * time.Millisecond
	}
	prefix, sniffedProto, sniffedDomain, err = PeekAndSniffTCPWithErr(conn, timeout)
	if err != nil {
		return nil, "", "", err
	}
	if needSniff && cr.Sniffing().Override && sniffedDomain != "" {
		meta.Destination = core.Destination{
			Host: sniffedDomain,
			Port: meta.Destination.Port,
		}
	}
	return prefix, sniffedProto, sniffedDomain, nil
}

func (r *Router) evalTCPAccessRules(
	ar *CompiledAccessRules,
	meta core.Metadata,
	origHostIP string,
	origIsIP bool,
	sniffedProto, sniffedDomain string,
) (ruleID int64, action string, blocked bool) {
	if ar == nil {
		return 0, "", false
	}
	matchDom := meta.Destination.Host
	if origIsIP && sniffedDomain != "" {
		matchDom = sniffedDomain
	}
	rule, hit := ar.Match(meta.UserID, matchDom, origHostIP, meta.Destination.Port, sniffedProto)
	if !hit {
		return 0, "", false
	}
	dstStr := meta.Destination.String()
	if origIsIP && sniffedDomain != "" {
		dstStr = net.JoinHostPort(sniffedDomain, strconv.Itoa(int(meta.Destination.Port)))
	}
	r.recordAccessRuleHit(meta, "tcp", rule, dstStr, origHostIP)
	return rule.ID, rule.Action, rule.Action == wire.AccessRuleActionBlock
}

func (r *Router) relayTCP(
	connCtx context.Context,
	conn, remote net.Conn,
	meta core.Metadata,
	entry *tracker.Entry,
	outCounter *outboundCounter,
	upBucket, downBucket *Bucket,
	prefix []byte,
	closeBoth func() error,
) {
	// 先回放嗅探阶段读取的首包，再把原始 conn 直接交给双向转发（保留 Linux splice）
	if len(prefix) > 0 {
		if upBucket != nil && upBucket.Rate() > 0 {
			if err := upBucket.WaitN(connCtx, len(prefix)); err != nil {
				return
			}
		}
		if r.tcpTimeout > 0 {
			_ = remote.SetWriteDeadline(time.Now().Add(r.tcpTimeout))
		}
		nw, werr := writeFull(remote, prefix)
		if nw > 0 {
			r.stats.AddUp(meta.UserID, meta.Inbound, uint64(nw))
			entry.AddUp(uint64(nw))
			if outCounter != nil {
				outCounter.up.Add(uint64(nw))
			}
		}
		if werr != nil {
			return
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// 上行：client -> remote
	go func() {
		defer wg.Done()
		err := r.copyDirection(connCtx, remote, conn, upBucket, func(n uint64) {
			r.stats.AddUp(meta.UserID, meta.Inbound, n)
			entry.AddUp(n)
			if outCounter != nil {
				outCounter.up.Add(n)
			}
		})
		if err != nil || !closeWrite(remote) {
			_ = closeBoth()
		}
	}()

	// 下行：remote -> client
	go func() {
		defer wg.Done()
		err := r.copyDirection(connCtx, conn, remote, downBucket, func(n uint64) {
			r.stats.AddDown(meta.UserID, meta.Inbound, n)
			entry.AddDown(n)
			if outCounter != nil {
				outCounter.down.Add(n)
			}
		})
		if err != nil || !closeWrite(conn) {
			_ = closeBoth()
		}
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-connCtx.Done():
		_ = closeBoth()
		<-done
	}
}

func (r *Router) copyDirection(ctx context.Context, dst, src net.Conn, b *Bucket, onBytes func(uint64)) error {
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	buf := *bp

	for {
		if r.tcpTimeout > 0 {
			_ = src.SetReadDeadline(time.Now().Add(r.tcpTimeout))
		}
		nr, rerr := src.Read(buf)
		if nr > 0 {
			if b != nil && b.Rate() > 0 {
				if err := b.WaitN(ctx, nr); err != nil {
					return err
				}
			}
			if r.tcpTimeout > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(r.tcpTimeout))
			}
			nw, werr := writeFull(dst, buf[:nr])
			if nw > 0 {
				onBytes(uint64(nw))
			}
			if werr != nil {
				return werr
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return rerr
		}
	}
}

func writeFull(w io.Writer, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := w.Write(b[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func closeWrite(c net.Conn) bool {
	type halfCloser interface {
		CloseWrite() error
	}
	if hc, ok := c.(halfCloser); ok {
		return hc.CloseWrite() == nil
	}
	return false
}
