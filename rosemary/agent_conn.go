package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

type recentAgentID struct {
	ID        string
	ConnID    string
	ExpiresAt time.Time
}

func agentFingerprint(osName, hostname, username string, subnets []string) string {
	cp := append([]string(nil), subnets...)
	sort.Strings(cp)
	return strings.Join([]string{osName, hostname, username, strings.Join(cp, ",")}, "\x00")
}

func rememberRecentAgentID(info *AgentInfo) {
	key := agentFingerprint(info.OS, info.Hostname, info.Username, info.Subnets)
	recentAgentIDs.Store(key, recentAgentID{
		ID:        info.ID,
		ConnID:    info.DirectWSConnID,
		ExpiresAt: time.Now().Add(2 * time.Minute),
	})
}

func reclaimRecentAgentID(registerMsg RegisterMessage) (string, bool) {
	key := agentFingerprint(registerMsg.OS, registerMsg.Hostname, registerMsg.Username, registerMsg.Subnets)
	v, ok := recentAgentIDs.Load(key)
	if !ok {
		return "", false
	}
	recent := v.(recentAgentID)
	if time.Now().After(recent.ExpiresAt) {
		recentAgentIDs.Delete(key)
		return "", false
	}
	if _, taken := connections[recent.ID]; taken {
		return "", false
	}
	return recent.ID, true
}

// authenticateWSAgent performs the challenge-response authentication handshake.
// cleanupAgentConn removes all state for a disconnected agent connection.
func cleanupAgentConn(connID string) {
	connLock.Lock()
	removedSet := make(map[string]bool)
	for id, agentInfo := range connections {
		if agentInfo.DirectWSConnID == connID {
			removedSet[id] = true
		}
	}
	// Collect subnets before deleting — removal is deferred by grace period.
	subnetsByAgent := make(map[string][]string)
	for id := range removedSet {
		if agentInfo, ok := connections[id]; ok {
			rememberRecentAgentID(agentInfo)
			subnetsByAgent[id] = agentInfo.Subnets
			delete(connections, id)
			log.Printf(colorBoldRed+"[-]"+colorReset+" Agent "+colorYellow+"%s"+colorReset+" disconnected and removed.", id)
		}
	}
	// For routes pointing to disconnecting agents, hand off to another
	// still-connected agent that also owns the subnet, or remove entirely.
	type subnetOp struct{ alternate string }
	subnetOps := make(map[string]subnetOp)
	for subnet, agentRouteID := range routingTable.routes {
		if !removedSet[agentRouteID] {
			continue
		}
		var alternate string
		subnetOwnersMu.Lock()
		for _, id := range subnetOwners[subnet] {
			if !removedSet[id] {
				if _, ok := connections[id]; ok {
					alternate = id
					break
				}
			}
		}
		subnetOwnersMu.Unlock()
		subnetOps[subnet] = subnetOp{alternate: alternate}
	}
	for subnet, op := range subnetOps {
		if op.alternate != "" {
			routingTable.routes[subnet] = op.alternate
		} else {
			routingTable.RemoveRoute(subnet)
		}
	}
	// Remove disconnecting agents from subnetOwners for subnets that were handed off.
	subnetOwnersMu.Lock()
	for agentID, subnets := range subnetsByAgent {
		for _, subnet := range subnets {
			owners := subnetOwners[subnet]
			kept := owners[:0]
			for _, id := range owners {
				if id != agentID {
					kept = append(kept, id)
				}
			}
			if len(kept) == 0 {
				delete(subnetOwners, subnet)
			} else {
				subnetOwners[subnet] = kept
			}
		}
	}
	subnetOwnersMu.Unlock()
	// Save port forwards before removing — restoreAgentForwards re-sends them if the same agent reconnects
	savedByAgent := make(map[string][]*PortForward)
	for listenerID, pf := range portForwards {
		if removedSet[pf.DestinationAgentID] {
			pfCopy := *pf
			savedByAgent[pf.DestinationAgentID] = append(savedByAgent[pf.DestinationAgentID], &pfCopy)
			delete(portForwards, listenerID)
			delete(portForwardLookup, fmt.Sprintf("%s:%d", pf.DestinationAgentID, pf.AgentListenPort))
		}
	}
	for agentID, fwds := range savedByAgent {
		recentForwardsByAgent.Store(agentID, fwds)
	}
	if rs, ok := rtnSinks[connID]; ok {
		go rs.close()
		delete(rtnSinks, connID)
	}
	if bc, ok := bindConns[connID]; ok {
		bc.Close()
		delete(bindConns, connID)
	}
	delete(bindWriteMus, connID)
	connLock.Unlock()

	// Defer iptables/route removal by 8 s so that existing tunneled TCP
	// connections survive brief agent reconnects (same behaviour as Ligolo).
	// The timer is cancelled in handleMsgRegisterWS/Bind if the agent
	// reclaims its previous ID before the timer fires.
	for agentID, subnets := range subnetsByAgent {
		t := time.AfterFunc(8*time.Second, func() {
			pendingSubnetCleanups.Delete(agentID)
			for _, subnet := range subnets {
				if subnetContainsServerIP(subnet) {
					continue
				}
				// Skip if another connected agent still owns this subnet.
				connLock.Lock()
				stillOwned := false
				for _, info := range connections {
					for _, s := range info.Subnets {
						if s == subnet {
							stillOwned = true
							break
						}
					}
					if stillOwned {
						break
					}
				}
				connLock.Unlock()
				if stillOwned {
					continue
				}
				activeSubnetRules.Delete(subnet)
				removeIptablesRule(subnet)
				removeUdpIptablesRule(subnet)
				removeIcmpIptablesRule(subnet)
				removeRoute(subnet)
			}
			if ip, ok := agentBypassIPs.LoadAndDelete(agentID); ok {
				activeAgentBypass.Delete(ip.(string))
				removeAgentBypassRules(ip.(string))
			}
		})
		pendingSubnetCleanups.Store(agentID, t)
	}

	pendingConns.Range(func(key, value interface{}) bool {
		pc := value.(*pendingConn)
		if removedSet[pc.agentID] {
			pc.conn.Close()
			pendingConns.Delete(key)
		}
		return true
	})
	serverFwdConns.Range(func(key, value interface{}) bool {
		fc := value.(*serverFwdConn)
		if removedSet[fc.agentID] {
			fc.conn.Close()
			serverFwdConns.Delete(key)
		}
		return true
	})
	for agentID := range removedSet {
		deleteUDPSessionsForAgent(agentID)
		releaseConnectSlotsForAgent(agentID)
		purgePreConnPoolsForAgent(agentID)
		agentLastSeenMu.Lock()
		delete(agentLastSeen, agentID)
		agentLastSeenMu.Unlock()
	}
	triggerDashboardBroadcast()
}

func relayConnMsg(msg Message, actualSourceAgentID string) {
	if err := sendControlMessageToAgent(msg.TargetAgentID, msg); err != nil {
		log.Printf("Error relaying message to %s: %v", msg.TargetAgentID, err)
	}
}

func dispatchConnMsg(msg Message, sourceID string, agentIP string, connID *string) {
	if msg.Type != "register" && sourceID != "" {
		markAgentSeen(sourceID)
	}
	switch msg.Type {
	case "register":
		handleMsgRegisterWS(msg, sourceID, agentIP, connID)
	case "connect_response":
		handleMsgConnectResp(msg)
	case "dns_response":
		handleMsgDNSResp(msg)
	case "start-agent-listener-response":
		handleMsgStartAgentListenerResp(msg)
	case "heartbeat":
		handleMsgHeartbeat(sourceID)
	case "forward":
		handleMsgForward(msg, sourceID)
	case "icmp-response":
		handleMsgICMPResp(msg, sourceID)
	case "icmp_proxy_response":
		handleMsgICMPProxyResp(msg)
	case "port-scan-response":
		handleMsgPortScanRespWS(msg, sourceID)
	case "ping-sweep-response":
		handleMsgPingSweepRespWS(msg)
	case "data":
		handleMsgData(msg)
	case "agent_fwd_open":
		handleMsgAgentFwdOpen(msg, sourceID)
	case "agent_fwd_data":
		handleMsgAgentFwdData(msg)
	}
}

// dispatchBindMsg handles a message from a TCP bind-connected agent.
func dispatchBindMsg(msg Message, sourceID string, agentIP string, connID *string) {
	if msg.Type != "register" && sourceID != "" {
		markAgentSeen(sourceID)
	}
	switch msg.Type {
	case "register":
		handleMsgRegisterBind(msg, sourceID, agentIP, connID)
	case "connect_response":
		handleMsgConnectResp(msg)
	case "dns_response":
		handleMsgDNSResp(msg)
	case "start-agent-listener-response":
		handleMsgStartAgentListenerResp(msg)
	case "heartbeat":
		handleMsgHeartbeat(sourceID)
	case "forward":
		handleMsgForward(msg, sourceID)
	case "icmp-response":
		handleMsgICMPResp(msg, sourceID)
	case "icmp_proxy_response":
		handleMsgICMPProxyResp(msg)
	case "port-scan-response":
		handleMsgPortScanRespBind(msg, sourceID)
	case "ping-sweep-response":
		handleMsgPingSweepRespBind(msg)
	case "data":
		handleMsgData(msg)
	case "agent_fwd_open":
		handleMsgAgentFwdOpen(msg, sourceID)
	case "agent_fwd_data":
		handleMsgAgentFwdData(msg)
	}
}

func handleMsgRegisterWS(msg Message, sourceID string, agentIP string, connID *string) {
	var registerMsg RegisterMessage
	if err := json.Unmarshal(msg.Payload, &registerMsg); err != nil {
		log.Printf("error unmarshalling register message: %v", err)
		return
	}
	registeringAgentID := sourceID
	if msg.OriginalAgentID != "" {
		registeringAgentID = msg.OriginalAgentID
	}
	connLock.Lock()
	if _, ok := connections[registeringAgentID]; !ok {
		if registeringAgentID == *connID {
			// Try to reclaim previous agent ID so forwards and tunnels survive reconnects
			if registerMsg.PrevID != "" {
				if prevInfo, occupied := connections[registerMsg.PrevID]; !occupied {
					registeringAgentID = registerMsg.PrevID
				} else {
					// Occupied — force-evict if the old connection is a zombie
					agentLastSeenMu.Lock()
					prevLastSeen := agentLastSeen[registerMsg.PrevID]
					agentLastSeenMu.Unlock()
					if time.Since(prevLastSeen) > 20*time.Second {
						prevConnID := prevInfo.DirectWSConnID
						if oldRS, rsOk := rtnSinks[prevConnID]; rsOk {
							go oldRS.close()
							delete(rtnSinks, prevConnID)
						}
						if oldBind, bindOk := bindConns[prevConnID]; bindOk {
							go oldBind.Close()
							delete(bindConns, prevConnID)
						}
						delete(bindWriteMus, prevConnID)
						delete(connections, registerMsg.PrevID)
						agentLastSeenMu.Lock()
						delete(agentLastSeen, registerMsg.PrevID)
						agentLastSeenMu.Unlock()
						logWarn("Force-evicted zombie %s (stale %.0fs) — %s is reclaiming its ID",
							registerMsg.PrevID, time.Since(prevLastSeen).Seconds(), sourceID)
						registeringAgentID = registerMsg.PrevID
					}
				}
			}
			if registeringAgentID == *connID {
				if recentID, ok := reclaimRecentAgentID(registerMsg); ok {
					registeringAgentID = recentID
					logVerbose("Reclaimed recent bind agent ID %s for %s/%s", recentID, registerMsg.Hostname, registerMsg.Username)
				}
			}
			if registeringAgentID == *connID {
				if recentID, ok := reclaimRecentAgentID(registerMsg); ok {
					registeringAgentID = recentID
					logVerbose("Reclaimed recent agent ID %s for %s/%s", recentID, registerMsg.Hostname, registerMsg.Username)
				}
			}
			// Fall back to new sequential ID if PrevID unavailable
			if registeringAgentID == *connID {
				for {
					candidate := fmt.Sprintf("agent-%d", nextAgentID)
					nextAgentID++
					if _, taken := connections[candidate]; !taken {
						registeringAgentID = candidate
						break
					}
				}
			}
			if rs, ok := rtnSinks[sourceID]; ok {
				rtnSinks[registeringAgentID] = rs
				delete(rtnSinks, sourceID)
			}
			*connID = registeringAgentID
		}
		// Cancel any pending subnet cleanup so existing tunneled connections
		// survive the reconnect without their iptables rules being torn down.
		if t, ok := pendingSubnetCleanups.LoadAndDelete(registeringAgentID); ok {
			t.(*time.Timer).Stop()
			log.Printf(colorBoldGreen+"[+]"+colorReset+" Cancelled subnet cleanup for reconnecting agent "+colorYellow+"%s"+colorReset, registeringAgentID)
		}
		agentInfo := AgentInfo{
			ID:             registeringAgentID,
			Subnets:        registerMsg.Subnets,
			DirectWSConnID: *connID,
			OS:             registerMsg.OS,
			Hostname:       registerMsg.Hostname,
			Username:       registerMsg.Username,
			LastSeen:       time.Now(),
			ConnectedAt:    time.Now(),
			HasInternet:    registerMsg.HasInternet,
		}
		connections[registeringAgentID] = &agentInfo
		agentLastSeenMu.Lock()
		agentLastSeen[registeringAgentID] = time.Now()
		agentLastSeenMu.Unlock()
	}
	connLock.Unlock()
	triggerDashboardBroadcast()
	registerAgentSubnets(registeringAgentID, registerMsg.Subnets, agentIP)
	go autoDiscoverSubnetDNS(registeringAgentID, registerMsg.Subnets)
	log.Printf(colorBoldGreen+"[+]"+colorReset+" Agent "+colorYellow+"%s"+colorReset+" connected with subnets: "+colorCyan+"%v"+colorReset, registeringAgentID, registerMsg.Subnets)
	sendControlMessageToAgent(registeringAgentID, Message{ //nolint:errcheck
		Type:            "register_ok",
		Payload:         []byte(fmt.Sprintf(`{"id": "%s"}`, registeringAgentID)),
		OriginalAgentID: registeringAgentID,
	})
	go restoreAgentForwards(registeringAgentID)
}

func handleMsgRegisterBind(msg Message, sourceID string, agentIP string, connID *string) {
	var registerMsg RegisterMessage
	if err := json.Unmarshal(msg.Payload, &registerMsg); err != nil {
		log.Printf("bind agent: bad register: %v", err)
		return
	}
	registeringAgentID := sourceID
	if msg.OriginalAgentID != "" {
		registeringAgentID = msg.OriginalAgentID
	}
	connLock.Lock()
	if _, ok := connections[registeringAgentID]; !ok {
		if registeringAgentID == *connID {
			// Try to reclaim previous agent ID so forwards survive reconnects
			if registerMsg.PrevID != "" {
				if prevInfo, occupied := connections[registerMsg.PrevID]; !occupied {
					registeringAgentID = registerMsg.PrevID
				} else {
					agentLastSeenMu.Lock()
					prevLastSeen := agentLastSeen[registerMsg.PrevID]
					agentLastSeenMu.Unlock()
					if time.Since(prevLastSeen) > 20*time.Second {
						prevConnID := prevInfo.DirectWSConnID
						if oldBind, bindOk := bindConns[prevConnID]; bindOk {
							go oldBind.Close()
							delete(bindConns, prevConnID)
						}
						delete(bindWriteMus, prevConnID)
						delete(connections, registerMsg.PrevID)
						agentLastSeenMu.Lock()
						delete(agentLastSeen, registerMsg.PrevID)
						agentLastSeenMu.Unlock()
						logWarn("Force-evicted zombie bind %s (stale %.0fs) — reclaiming ID",
							registerMsg.PrevID, time.Since(prevLastSeen).Seconds())
						registeringAgentID = registerMsg.PrevID
					}
				}
			}
			if registeringAgentID == *connID {
				for {
					candidate := fmt.Sprintf("agent-%d", nextAgentID)
					nextAgentID++
					if _, taken := connections[candidate]; !taken {
						registeringAgentID = candidate
						break
					}
				}
			}
			if bc, ok := bindConns[*connID]; ok {
				bindConns[registeringAgentID] = bc
				delete(bindConns, *connID)
			}
			if mu, ok := bindWriteMus[*connID]; ok {
				bindWriteMus[registeringAgentID] = mu
				delete(bindWriteMus, *connID)
			}
			*connID = registeringAgentID
		}
		// Cancel any pending subnet cleanup so existing tunneled connections
		// survive the reconnect without their iptables rules being torn down.
		if t, ok := pendingSubnetCleanups.LoadAndDelete(registeringAgentID); ok {
			t.(*time.Timer).Stop()
			log.Printf(colorBoldGreen+"[+]"+colorReset+" Cancelled subnet cleanup for reconnecting bind agent "+colorYellow+"%s"+colorReset, registeringAgentID)
		}
		agentInfo := AgentInfo{
			ID:             registeringAgentID,
			Subnets:        registerMsg.Subnets,
			DirectWSConnID: *connID,
			OS:             registerMsg.OS,
			Hostname:       registerMsg.Hostname,
			Username:       registerMsg.Username,
			LastSeen:       time.Now(),
			ConnectedAt:    time.Now(),
			HasInternet:    registerMsg.HasInternet,
		}
		connections[registeringAgentID] = &agentInfo
		agentLastSeenMu.Lock()
		agentLastSeen[registeringAgentID] = time.Now()
		agentLastSeenMu.Unlock()
	}
	connLock.Unlock()
	triggerDashboardBroadcast()
	registerAgentSubnets(registeringAgentID, registerMsg.Subnets, agentIP)
	go autoDiscoverSubnetDNS(registeringAgentID, registerMsg.Subnets)
	log.Printf(colorBoldGreen+"[+]"+colorReset+" Bind agent "+colorYellow+"%s"+colorReset+" connected with subnets: "+colorCyan+"%v"+colorReset, registeringAgentID, registerMsg.Subnets)
	sendControlMessageToAgent(registeringAgentID, Message{ //nolint:errcheck
		Type:            "register_ok",
		Payload:         []byte(fmt.Sprintf(`{"id": "%s"}`, registeringAgentID)),
		OriginalAgentID: registeringAgentID,
	})
	go restoreAgentForwards(registeringAgentID)
}

func autoDiscoverSubnetDNS(agentID string, subnets []string) {
	for _, subnet := range subnets {
		if _, already := getSubnetDNSServer(subnet); already {
			continue
		}
		_, ipnet, err := net.ParseCIDR(subnet)
		if err != nil {
			continue
		}
		ones, bits := ipnet.Mask.Size()
		if bits-ones > 12 {
			continue
		}
		req := PingSweepRequest{Subnet: subnet, TimeoutMs: 300, Workers: 100}
		payload, err := json.Marshal(req)
		if err != nil {
			continue
		}
		msg := Message{
			Type:            "ping-sweep-request",
			Payload:         payload,
			OriginalAgentID: "server",
			TargetAgentID:   agentID,
		}
		sendControlMessageToAgent(agentID, msg) //nolint:errcheck
	}
}

// registerAgentSubnets sets up routing/iptables for each subnet the agent owns.
func registerAgentSubnets(agentID string, subnets []string, agentIP string) {
	// The agent lives inside a subnet it advertises, and its control channel is UDP
	// (QUIC). Install a high-priority bypass for the agent's own /32 FIRST, so the
	// server's packets back to the agent are never pulled into the subnet TPROXY/
	// REDIRECT rules - otherwise the control channel is severed the instant the
	// subnet registers (register_ok never arrives, agent reaped at stale timeout).
	if isPrivileged() && agentIP != "" {
		if _, loaded := activeAgentBypass.LoadOrStore(agentIP, struct{}{}); !loaded {
			if err := addAgentBypassRules(agentIP); err != nil {
				log.Printf("Failed to add control-channel bypass for %s: %v", agentIP, err)
				activeAgentBypass.Delete(agentIP)
			}
		}
		agentBypassIPs.Store(agentID, agentIP)
	}
	for _, subnet := range subnets {
		routingTable.AddRoute(subnet, agentID)
		if isPrivileged() {
			applySubnetRules(subnet, agentIP)
		} else {
			log.Printf("Not root, skipping iptables rule and route for %s", subnet)
		}
	}
}

func applySubnetRules(subnet, agentIP string) {
	if subnetContainsServerIP(subnet) {
		logVerbose("Skipping iptables rule and route for %s (server is on this subnet)", subnet)
		return
	}
	if !isValidCIDR(subnet) {
		log.Printf("Invalid subnet format '%s' received from agent. Skipping iptables rules.", subnet)
		return
	}
	if runtime.GOOS == "linux" && routeExistsForSubnet(subnet) {
		log.Printf("Skipping transparent rules for %s: exact kernel route already exists", subnet)
		return
	}
	// If the agent reconnected within the grace period the rules are still
	// installed — re-adding with -A would duplicate them.
	if _, alreadyActive := activeSubnetRules.LoadOrStore(subnet, struct{}{}); alreadyActive {
		logVerbose("Subnet %s rules still active (reconnect within grace period), skipping re-add", subnet)
		return
	}
	if err := addIptablesRule(subnet, agentIP); err != nil {
		log.Printf("Failed to add iptables rule for %s: %v", subnet, err)
	} else {
		cleanupMu.Lock()
		addedIptables = append(addedIptables, subnet)
		cleanupMu.Unlock()
	}
	if err := addUdpIptablesRule(subnet); err != nil {
		log.Printf("Failed to add UDP iptables rule for %s: %v", subnet, err)
	} else {
		cleanupMu.Lock()
		addedUdpIptables = append(addedUdpIptables, subnet)
		cleanupMu.Unlock()
	}
	if err := addIcmpIptablesRule(subnet); err != nil {
		log.Printf("Failed to add ICMP iptables rule for %s: %v", subnet, err)
	} else {
		cleanupMu.Lock()
		addedIcmpIptables = append(addedIcmpIptables, subnet)
		cleanupMu.Unlock()
	}
	if runtime.GOOS != "windows" {
		if err := addRoute(subnet, agentIP); err != nil {
			log.Printf("Failed to add route for %s: %v", subnet, err)
		}
	}
}

func handleMsgConnectResp(msg Message) {
	var resp ConnectResponse
	if err := json.Unmarshal(msg.Payload, &resp); err != nil {
		log.Printf("error unmarshalling connect_response: %v", err)
		return
	}
	if ch, ok := respChanMap.Load(resp.ConnID); ok {
		select {
		case ch.(chan ConnectResponse) <- resp:
		default:
		}
	} else {
		logVerbose("Late connect_response connID=%s success=%v", resp.ConnID, resp.Success)
	}
}

func handleMsgDNSResp(msg Message) {
	var respMsg DNSResponseMessage
	if err := json.Unmarshal(msg.Payload, &respMsg); err != nil {
		log.Printf("Invalid dns_response: %v", err)
		return
	}
	if ch, ok := pendingDNSRequests.Load(respMsg.RequestID); ok {
		select {
		case ch.(chan *DNSResponseMessage) <- &respMsg:
		default:
		}
	}
}

func handleMsgStartAgentListenerResp(msg Message) {
	var resp StartAgentListenerResponse
	if err := json.Unmarshal(msg.Payload, &resp); err != nil {
		log.Printf("Invalid start-agent-listener-response: %v", err)
		return
	}
	if ch, ok := listenerStartAcks.Load(resp.ListenerID); ok {
		select {
		case ch.(chan StartAgentListenerResponse) <- resp:
		default:
		}
	}
}

func handleMsgHeartbeat(agentID string) {
	markAgentSeen(agentID)
	triggerDashboardBroadcast()
}

func markAgentSeen(agentID string) {
	now := time.Now()
	agentLastSeenMu.Lock()
	agentLastSeen[agentID] = now
	agentLastSeenMu.Unlock()
	connLock.Lock()
	if info, ok := connections[agentID]; ok {
		info.LastSeen = now
	}
	connLock.Unlock()
}

func startAgentStaleSweeper() {
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for range t.C {
			var staleConnIDs []string
			now := time.Now()
			connLock.Lock()
			agentLastSeenMu.Lock()
			for agentID, info := range connections {
				lastSeen := info.LastSeen
				if t, ok := agentLastSeen[agentID]; ok {
					lastSeen = t
				}
				if !lastSeen.IsZero() && now.Sub(lastSeen) > agentStaleTimeout {
					staleConnIDs = append(staleConnIDs, info.DirectWSConnID)
				}
			}
			agentLastSeenMu.Unlock()
			connLock.Unlock()
			for _, connID := range staleConnIDs {
				cleanupAgentConn(connID)
			}
		}
	}()
}

func handleMsgForward(msg Message, sourceID string) {
	var forwardMsg ForwardMessage
	if err := json.Unmarshal(msg.Payload, &forwardMsg); err != nil {
		log.Printf("error unmarshalling forward message: %v", err)
		return
	}
	sendControlMessageToAgent(forwardMsg.DestinationAgentID, Message{
		Type:            "forward",
		Payload:         msg.Payload,
		OriginalAgentID: sourceID,
		TargetAgentID:   forwardMsg.DestinationAgentID,
	})
}

func handleMsgICMPResp(msg Message, sourceID string) {
	var resp ICMPResponse
	if err := json.Unmarshal(msg.Payload, &resp); err != nil {
		log.Printf("error unmarshalling icmp-response: %v", err)
		return
	}
	prefix := colorBoldGreen + "[+]" + colorReset
	if !resp.Success {
		prefix = colorBoldRed + "[-]" + colorReset
	}
	line := fmt.Sprintf(
		"%s ICMP %s%s%s → %s%s%s seq=%d rtt=%s%.2fms%s err=%s",
		prefix,
		colorCyan, sourceID, colorReset,
		colorYellow, resp.Target, colorReset,
		resp.Seq,
		colorBoldGreen, resp.RttMs, colorReset,
		resp.Error,
	)
	broadcastToListeners(line)
	pingHistoryMu.Lock()
	pingHistory = append(pingHistory, PingRecord{
		Time:    time.Now(),
		AgentID: sourceID,
		Target:  resp.Target,
		Seq:     resp.Seq,
		Success: resp.Success,
		RttMs:   resp.RttMs,
		Error:   resp.Error,
	})
	if len(pingHistory) > 100 {
		pingHistory = pingHistory[len(pingHistory)-100:]
	}
	pingHistoryMu.Unlock()
}

func handleMsgICMPProxyResp(msg Message) {
	var resp ICMPProxyResponse
	if err := json.Unmarshal(msg.Payload, &resp); err != nil {
		log.Printf("error unmarshalling icmp_proxy_response: %v", err)
		return
	}
	if ch, ok := pendingICMPProxy.Load(resp.ConnID); ok {
		ch.(chan ICMPProxyResponse) <- resp
	}
}

func handleMsgPortScanRespWS(msg Message, sourceID string) {
	var resp PortScanResponse
	if err := json.Unmarshal(msg.Payload, &resp); err != nil {
		log.Printf("error unmarshalling port-scan-response: %v", err)
		return
	}
	header := fmt.Sprintf(
		colorBoldCyan+"[*]"+colorReset+" Port scan — agent %s%s%s on %s%s%s (%s)\n",
		colorCyan, sourceID, colorReset,
		colorYellow, resp.Target, colorReset,
		resp.Proto,
	)
	broadcastToListeners(header)
	isUDP := strings.ToLower(resp.Proto) == "udp"
	for _, r := range resp.Results {
		if r.Open {
			if isUDP {
				broadcastToListeners(fmt.Sprintf("  "+colorGreen+"open|filtered"+colorReset+" %5d\n", r.Port))
			} else {
				broadcastToListeners(fmt.Sprintf("  "+colorBoldGreen+"open"+colorReset+"          %5d\n", r.Port))
			}
		} else if r.Error != "" {
			broadcastToListeners(fmt.Sprintf("  "+colorRed+"err"+colorReset+"           %5d %s\n", r.Port, r.Error))
		}
	}
}

func handleMsgPortScanRespBind(msg Message, sourceID string) {
	var resp PortScanResponse
	if err := json.Unmarshal(msg.Payload, &resp); err != nil {
		return
	}
	broadcastToListeners(fmt.Sprintf("Port scan from agent %s on %s (%s)\n", sourceID, resp.Target, resp.Proto))
	isUDP := strings.ToLower(resp.Proto) == "udp"
	for _, r := range resp.Results {
		if r.Open {
			if isUDP {
				broadcastToListeners(fmt.Sprintf("  open|filtered %5d\n", r.Port))
			} else {
				broadcastToListeners(fmt.Sprintf("  open          %5d\n", r.Port))
			}
		} else if r.Error != "" {
			broadcastToListeners(fmt.Sprintf("  err           %5d %s\n", r.Port, r.Error))
		}
	}
}

func resolveHostnames(ips []string) map[string]string {
	result := make(map[string]string, len(ips))
	var mu sync.Mutex
	var wg sync.WaitGroup
	resolver := &net.Resolver{}
	for _, ip := range ips {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			names, err := resolver.LookupAddr(ctx, ip)
			if err != nil || len(names) == 0 {
				return
			}
			mu.Lock()
			result[ip] = strings.TrimSuffix(names[0], ".")
			mu.Unlock()
		}(ip)
	}
	wg.Wait()
	return result
}

func resolveMissingHostnames(results []PingSweepResult) map[string]string {
	var needLookup []string
	for _, h := range results {
		if h.Hostname == "" {
			needLookup = append(needLookup, h.IP)
		}
	}
	if len(needLookup) == 0 {
		return nil
	}
	return resolveHostnames(needLookup)
}

func autoConfigureDiscoveredDNS(subnet string, results []PingSweepResult) string {
	if _, already := getSubnetDNSServer(subnet); already {
		return ""
	}
	for _, h := range results {
		if !h.IsDNS {
			continue
		}
		setSubnetDNSServer(subnet, h.IP)
		name := h.Hostname
		if name == "" {
			name = h.IP
		}
		log.Printf("[discover] auto-configured DNS for subnet %s -> %s (%s)", subnet, h.IP, name)
		appendServerLog(fmt.Sprintf("[+] Auto-detected DNS server %s (%s) for subnet %s; DNS override configured automatically", h.IP, name, subnet))
		return fmt.Sprintf("Auto-detected DNS server %s (%s); DNS override configured automatically.\n", h.IP, name)
	}
	return ""
}

func handleMsgPingSweepRespWS(msg Message) {
	var resp PingSweepResponse
	if err := json.Unmarshal(msg.Payload, &resp); err != nil {
		log.Printf("error unmarshalling ping-sweep-response: %v", err)
		return
	}
	dnsFallback := resolveMissingHostnames(resp.Results)
	var output strings.Builder
	fmt.Fprintf(&output, colorBoldCyan+"[*]"+colorReset+" Discover %s%s%s: "+colorBoldWhite+"%d hosts up"+colorReset+":\n",
		colorYellow, resp.Subnet, colorReset, len(resp.Results))
	for _, h := range resp.Results {
		hostname := h.Hostname
		if hostname == "" {
			hostname = dnsFallback[h.IP]
		}
		if hostname == "" {
			hostname = "-"
		}
		dnsTag := ""
		if h.IsDNS {
			dnsTag = colorDim + " [dns]" + colorReset
		}
		fmt.Fprintf(&output, "  "+colorGreen+"%-18s"+colorReset+"  "+colorCyan+"%-30s"+colorReset+"  "+colorDim+"%.1f ms"+colorReset+"%s\n", h.IP, hostname, float64(h.RTT), dnsTag)
	}
	if note := autoConfigureDiscoveredDNS(resp.Subnet, resp.Results); note != "" {
		fmt.Fprintf(&output, colorBoldGreen+"[+]"+colorReset+" %s", note)
	}
	broadcastToListeners(output.String())
}

func handleMsgPingSweepRespBind(msg Message) {
	var resp PingSweepResponse
	if err := json.Unmarshal(msg.Payload, &resp); err != nil {
		return
	}
	dnsFallback := resolveMissingHostnames(resp.Results)
	var output strings.Builder
	fmt.Fprintf(&output, "Ping sweep on %s (%d hosts up):\n", resp.Subnet, len(resp.Results))
	for _, h := range resp.Results {
		hostname := h.Hostname
		if hostname == "" {
			hostname = dnsFallback[h.IP]
		}
		if hostname == "" {
			hostname = "-"
		}
		dnsTag := ""
		if h.IsDNS {
			dnsTag = " [dns]"
		}
		fmt.Fprintf(&output, "  %s  %s  (%.1f ms)%s\n", h.IP, hostname, float64(h.RTT), dnsTag)
	}
	if note := autoConfigureDiscoveredDNS(resp.Subnet, resp.Results); note != "" {
		fmt.Fprintf(&output, "[+] %s", note)
	}
	broadcastToListeners(output.String())
}

func handleMsgData(msg Message) {
	var dataMsg DataMessage
	if err := json.Unmarshal(msg.Payload, &dataMsg); err != nil {
		log.Printf("error unmarshalling data message: %v", err)
		return
	}
	if dataMsg.Compressed && len(dataMsg.Data) > 0 {
		dec, err := decompressData(dataMsg.Data)
		if err != nil {
			log.Printf("data decompress error: %v", err)
			return
		}
		dataMsg.Data = dec
	}
	if value, ok := pendingConns.Load(dataMsg.ConnID); ok {
		p := value.(*pendingConn)
		if dataMsg.Close {
			p.closeConn()
			pendingConns.Delete(dataMsg.ConnID)
		} else {
			p.send(dataMsg.Data)
		}
	} else if value, ok := pendingUDPConns.Load(dataMsg.ConnID); ok {
		s := value.(*udpSession)
		if dataMsg.Close {
			deleteUDPSessionByConnID(dataMsg.ConnID)
		} else if udpListener != nil && s.clientAddr != nil {
			sendUDPResponse(s.clientAddr, s.remoteAddr.IP, s.remoteAddr.Port, dataMsg.Data)
			s.expire = time.Now().Add(udpTimeout)
		}
	}
}

func handleMsgAgentFwdOpen(msg Message, sourceID string) {
	var req AgentFwdOpen
	if err := json.Unmarshal(msg.Payload, &req); err != nil {
		log.Printf("agent_fwd_open unmarshal error: %v", err)
		return
	}
	go handleAgentFwdOpen(req, sourceID)
}

func handleMsgAgentFwdData(msg Message) {
	var dm DataMessage
	if err := json.Unmarshal(msg.Payload, &dm); err != nil {
		log.Printf("agent_fwd_data unmarshal error: %v", err)
		return
	}
	if dm.Compressed && len(dm.Data) > 0 {
		dec, err := decompressData(dm.Data)
		if err != nil {
			log.Printf("agent_fwd_data decompress error: %v", err)
			return
		}
		dm.Data = dec
	}
	if value, ok := serverFwdConns.Load(dm.ConnID); ok {
		fc := value.(*serverFwdConn)
		if dm.Close {
			fc.conn.Close()
			serverFwdConns.Delete(dm.ConnID)
		} else {
			if _, err := fc.conn.Write(dm.Data); err != nil {
				fc.conn.Close()
				serverFwdConns.Delete(dm.ConnID)
			}
		}
	}
}

func readBindAgentFrame(conn net.Conn) ([]byte, error) {
	lenBuf := make([]byte, 4)
	if _, err := io.ReadFull(conn, lenBuf); err != nil {
		return nil, err
	}
	msgLen := int(lenBuf[0])<<24 | int(lenBuf[1])<<16 | int(lenBuf[2])<<8 | int(lenBuf[3])
	if msgLen <= 0 || msgLen > 4<<20 {
		return nil, fmt.Errorf("bind: invalid frame length %d", msgLen)
	}
	data := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, data); err != nil {
		return nil, err
	}
	return data, nil
}

// handleBindAgentConn handles an incoming TCP bind agent connection.
func handleBindAgentConn(conn net.Conn, state *bindConnectState) {
	defer conn.Close()
	agentIP := strings.Split(conn.RemoteAddr().String(), ":")[0]

	if tc, ok := conn.(*net.TCPConn); ok {
		tc.SetKeepAlive(true)
		tc.SetKeepAlivePeriod(15 * time.Second)
		tc.SetNoDelay(true)
	}

	connLock.Lock()
	directConnectedAgentID := fmt.Sprintf("conn-%d", nextAgentID)
	nextAgentID++
	bindConns[directConnectedAgentID] = conn
	bindWriteMus[directConnectedAgentID] = &sync.Mutex{}
	connLock.Unlock()

	if state != nil {
		state.connIDMu.Lock()
		state.connID = directConnectedAgentID
		state.connIDMu.Unlock()
	}

	defer func() { cleanupAgentConn(directConnectedAgentID) }()

	for {
		data, err := readBindAgentFrame(conn)
		if err != nil {
			if !isNormalCloseError(err) {
				log.Printf("Bind agent %s read error: %v", directConnectedAgentID, err)
			}
			return
		}
		plaintext, err := decrypt(data, getEncryptionKey())
		if err != nil {
			logVerbose("Bind agent %s decrypt error: %v", directConnectedAgentID, err)
			continue
		}
		var msg Message
		if err := json.Unmarshal(plaintext, &msg); err != nil {
			logVerbose("Bind agent %s unmarshal error: %v", directConnectedAgentID, err)
			continue
		}
		actualSourceAgentID := directConnectedAgentID
		if msg.OriginalAgentID != "" {
			actualSourceAgentID = msg.OriginalAgentID
		}
		if msg.TargetAgentID != "" && msg.TargetAgentID != "server" && msg.TargetAgentID != actualSourceAgentID {
			relayMsg := Message{
				Type:            msg.Type,
				Payload:         msg.Payload,
				OriginalAgentID: actualSourceAgentID,
				TargetAgentID:   msg.TargetAgentID,
			}
			if err := sendControlMessageToAgent(msg.TargetAgentID, relayMsg); err != nil {
				log.Printf("Bind relay to %s failed: %v", msg.TargetAgentID, err)
			}
			continue
		}
		dispatchBindMsg(msg, actualSourceAgentID, agentIP, &directConnectedAgentID)
	}
}
