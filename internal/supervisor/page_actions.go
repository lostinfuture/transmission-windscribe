package supervisor

import (
	"errors"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"transmission-windscribe/internal/windscribe"
)

const (
	loginWait = 30 * time.Second
	mfaBudget = 180 * time.Second
	pageCLI   = 10 * time.Second
)

func (s *Sup) dispatch(call pageCall) {
	if call.Req.Path != "/" {
		s.busy.set(true)
		defer s.busy.set(false)
	}
	if s.login != nil && call.Req.Path != "/" && call.Req.Path != "/login" && call.Req.Path != "/login/code" {
		s.flash = "finish login first"
		v := s.view()
		s.setView(v)
		call.Reply <- v
		return
	}
	var v view
	switch call.Req.Path {
	case "/":
		v = s.onGet(call.Req)
	case "/login":
		v = s.onLogin(call.Req)
	case "/login/code":
		v = s.onCode(call.Req)
	case "/connect":
		v = s.onConnect(call.Req)
	case "/disconnect":
		v = s.onDisconnect()
	case "/firewall":
		v = s.onFirewall(call.Req)
	case "/ip/rotate":
		v = s.onRotate()
	case "/ip/fav":
		v = s.onSimple("ip", "fav")
	case "/ip/unfav":
		v = s.onUnfav(call.Req)
	case "/logout":
		v = s.onLogout(call.Req)
	case "/logs/send":
		v = s.onSimple("logs", "send")
	case "/preferences/reload":
		v = s.onSimple("preferences", "reload")
	case "/keylimit":
		v = s.onChoice(call.Req, "behavior", []string{"keep", "delete"}, "keylimit")
	case "/ignoresslerrors":
		v = s.onChoice(call.Req, "state", []string{"on", "off"}, "ignoresslerrors")
	case "/ports":
		v = s.onChoice(call.Req, "protocol", protocols, "ports")
	case "/amneziawg":
		v = s.onSimple("amneziawg")
	case "/status":
		v = s.onStatus()
	default:
		s.flash = "that command is not on the page"
		v = s.view()
	}
	s.setView(v)
	call.Reply <- v
}

func (s *Sup) onGet(req pageRequest) view {
	if s.login != nil || s.phase == phaseLogin || s.phase == phaseBoot || s.captcha {
		return s.takeView()
	}
	s.list = req.List
	if st, _, err := s.status(pageCLI); err == nil {
		s.noteStatus(st)
		if st.Login != "Logged in" {
			s.sessionLost()
			return s.takeView()
		}
	}
	args := []string{"locations"}
	if req.List == "fav" || req.List == "static" {
		args = append(args, req.List)
	}
	if out, _, err := s.call(pageCLI, args...); err == nil {
		s.locations = windscribe.ParseLocations(out, req.List)
	}
	return s.takeView()
}

func (s *Sup) takeView() view {
	v := s.view()
	s.flash = ""
	return v
}

func (s *Sup) view() view {
	phase := s.phase
	if s.captcha {
		phase = "captcha"
	} else if s.login != nil && !s.mfaUntil.IsZero() {
		phase = "mfa"
	}
	portField := ""
	if s.argvPort != 0 {
		portField = strconv.Itoa(s.argvPort)
	}
	return view{
		Token: s.token, Phase: phase, Flash: s.flash, Locations: s.locations, List: s.list,
		Protocol: s.protocol, Protocols: protocols, PortField: portField, Location: s.location,
		Static: s.static, Firewall: s.firewall, Tunnel: s.phase == phaseUp, Bind: s.bind4,
		Exit: s.exitIP, ExecCmd: s.execCmd(), Groups: groupLocations(s.locations),
		ConnectState: s.connectState, FirewallState: s.firewallState,
	}
}

func groupLocations(locs []windscribe.Location) []locGroup {
	var best, static []windscribe.Location
	order := make([]string, 0)
	buckets := map[string][]windscribe.Location{}
	for _, loc := range locs {
		if loc.NoP2P {
			continue
		}
		switch {
		case loc.Best:
			best = append(best, loc)
		case loc.Static:
			static = append(static, loc)
		default:
			name := loc.Country
			if name == "" {
				name = "Locations"
			}
			if _, ok := buckets[name]; !ok {
				order = append(order, name)
			}
			buckets[name] = append(buckets[name], loc)
		}
	}
	out := make([]locGroup, 0, len(order)+2)
	if len(best) > 0 {
		out = append(out, locGroup{Name: "Best", Rows: best})
	}
	if len(static) > 0 {
		out = append(out, locGroup{Name: "Static IPs", Rows: static})
	}
	for _, name := range order {
		out = append(out, locGroup{Name: name, Rows: buckets[name]})
	}
	return out
}

func (s *Sup) onLogin(req pageRequest) view {
	if s.login != nil {
		return s.view()
	}
	user := req.Form.Get("username")
	pass := req.Form.Get("password")
	if strings.TrimSpace(user) == "" || pass == "" || strings.ContainsAny(user, "\r\n") || strings.ContainsAny(pass, "\r\n") {
		s.flash = "username and password are required"
		s.phase = phaseLogin
		s.captcha = false
		return s.view()
	}
	if err := s.hold.lock(15*time.Second, s.stop); err != nil {
		if !errors.Is(err, errStopped) {
			s.flash = "cli lock busy"
		}
		return s.view()
	}
	s.pass = pass
	p, err := startProc(s.reaper, procSpec{
		Path: s.cfg.CLI, Args: []string{"login", user, pass}, Env: s.vpnEnv(), Cred: s.cred, Stdin: true,
	})
	if err != nil {
		s.hold.unlock()
		s.pass = ""
		s.flash = "could not start login"
		return s.view()
	}
	s.login = p
	s.watch("login", p)
	kind, text := p.acc.waitKind(0, time.Now().Add(loginWait), s.stop)
	return s.finishLogin(kind, text, true)
}

func (s *Sup) onCode(req pageRequest) view {
	if s.login == nil {
		s.captcha = false
		s.mfaUntil = time.Time{}
		s.phase = phaseLogin
		s.flash = "the login session ended"
		return s.view()
	}
	code := req.Form.Get("code")
	fields := strings.Fields(code)
	if len(fields) != 1 || fields[0] != code {
		s.flash = "the code is one token"
		return s.view()
	}
	prev := len(s.login.acc.String())
	s.pass = code
	if err := s.login.Write([]byte(code + "\n")); err != nil {
		s.pass = ""
		s.flash = "could not write the code"
		return s.view()
	}
	kind, text := s.login.acc.waitKind(prev, time.Now().Add(loginWait), s.stop)
	return s.finishLogin(kind, text, false)
}

func (s *Sup) finishLogin(kind, text string, muHeld bool) view {
	s.flash = s.redactText(text)
	s.pass = ""
	if kind == "mfa" && s.login != nil {
		select {
		case <-s.login.finished:
			kind = "exit"
		default:
		}
	}
	switch kind {
	case "mfa":
		if muHeld {
			s.hold.releaseMu()
		}
		s.mfaUntil = time.Now().Add(mfaBudget)
		s.captcha = false
		s.phase = phaseLogin
		return s.view()
	case "captcha":
		s.killLogin(muHeld)
		s.captcha = true
		s.phase = phaseLogin
		return s.view()
	case "logged-in":
		s.finishLoginChild(muHeld)
		s.captcha = false
		return s.afterLogin()
	default:
		s.killLogin(muHeld)
		s.captcha = false
		s.phase = phaseLogin
		return s.view()
	}
}

func (s *Sup) finishLoginChild(muHeld bool) {
	if s.login != nil {
		s.login.CloseStdin()
		_, _, _ = s.login.collect(pageCLI)
		s.login = nil
	}
	s.releaseHold(muHeld)
}

func (s *Sup) killLogin(muHeld bool) {
	if s.login != nil {
		s.login.CloseStdin()
		_ = s.login.Kill()
		<-s.login.finished
		s.login = nil
	}
	s.releaseHold(muHeld)
}

func (s *Sup) releaseHold(muHeld bool) {
	if muHeld {
		s.hold.unlock()
	} else {
		s.hold.drop()
	}
	s.mfaUntil = time.Time{}
}

func (s *Sup) expireMFA() {
	if s.login == nil {
		s.mfaUntil = time.Time{}
		return
	}
	s.killLogin(false)
	s.captcha = false
	s.phase = phaseLogin
	s.flash = "the 2FA code timed out"
	s.setView(s.view())
}

func (s *Sup) afterLogin() view {
	s.warnedLogin = true
	v := s.withOp(func() error { return s.bringUp(true) })
	if s.phase != phaseUp {
		return v
	}
	if out, _, err := s.call(pageCLI, "locations"); err == nil {
		s.locations = windscribe.ParseLocations(out, s.list)
		v = s.view()
	}
	return v
}

func (s *Sup) onConnect(req pageRequest) view {
	if s.phase == phaseLogin || s.phase == phaseBoot || s.login != nil {
		s.flash = "log in first"
		return s.view()
	}
	form, err := parseConnectForm(req.Form, s.protocol)
	if err != nil {
		s.flash = err.Error()
		return s.view()
	}
	prevLoc, prevProto, prevArgv, prevGate := s.location, s.protocol, s.argvPort, s.gatePort
	prevStatic, prevLast := s.static, s.useLast
	s.protocol = form.protocol
	s.argvPort = form.port
	s.gatePort = form.port
	if s.gatePort == 0 {
		s.gatePort = 443
	}
	s.static = form.static && !form.useLast
	s.useLast = form.useLast
	if form.useLast {
		s.location = ""
	} else {
		s.location = form.location
	}
	v := s.withOp(func() error { return s.bringUp(true) })
	if s.phase != phaseUp {
		s.location, s.protocol, s.argvPort, s.gatePort = prevLoc, prevProto, prevArgv, prevGate
		s.static, s.useLast = prevStatic, prevLast
		return s.view()
	}
	saved := windscribe.Choice{Protocol: form.protocol, Port: form.port}
	if !form.useLast {
		saved.Location = form.location
		saved.Static = form.static
	}
	if err := windscribe.SaveChoice(filepath.Join(s.cfg.HomeVPN, "wrapper.json"), saved, 61000, 61000); err != nil {
		s.flash = "could not save the location"
		return s.view()
	}
	return v
}

type connectForm struct {
	location string
	protocol string
	port     int
	static   bool
	useLast  bool
}

func parseConnectForm(form url.Values, fallbackProtocol string) (connectForm, error) {
	proto := strings.ToLower(strings.TrimSpace(form.Get("protocol")))
	if proto == "" {
		proto = fallbackProtocol
	}
	switch proto {
	case "wireguard", "udp", "tcp", "stealth", "wstunnel":
	default:
		return connectForm{}, errors.New("protocol is not allowed")
	}
	port := 0
	if raw := strings.TrimSpace(form.Get("port")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 65535 {
			return connectForm{}, errors.New("port is not allowed")
		}
		port = n
	}
	loc := strings.TrimSpace(form.Get("location"))
	if loc == "" {
		return connectForm{protocol: proto, port: port, useLast: true}, nil
	}
	if err := validLocation(loc); err != nil {
		return connectForm{}, errors.New("location is not allowed")
	}
	return connectForm{
		location: loc, protocol: proto, port: port, static: form.Get("static") == "1",
	}, nil
}

func (s *Sup) onDisconnect() view {
	s.operator = true
	s.writeStatus()
	s.stopTM(0)
	out, _, err := s.call(30*time.Second, "disconnect")
	s.flash = s.redactText(out)
	s.phase = phaseDown
	s.loopOK = false
	s.connectState = ""
	s.exitIP = ""
	s.bind4 = ""
	if err != nil && s.flash == "" {
		s.flash = s.redactText(err.Error())
	}
	s.operator = false
	s.writeStatus()
	return s.view()
}

func (s *Sup) onFirewall(req pageRequest) view {
	if s.phase == phaseLogin || s.phase == phaseBoot || s.login != nil {
		s.flash = "log in first"
		return s.view()
	}
	state := req.Form.Get("state")
	if state != "on" && state != "off" {
		s.flash = "firewall state is on or off"
		return s.view()
	}
	prevFirewall := s.firewall
	s.firewall = state == "on"
	return s.withOp(func() error {
		if err := s.applyFirewall(); err != nil {
			s.firewall = prevFirewall
			return err
		}
		if s.phase != phaseUp {
			return nil
		}
		if err := s.checkResolv(); err != nil {
			return err
		}
		bind, err := s.discover()
		if err != nil {
			return err
		}
		prev := s.bind4
		s.bind4 = bind
		if s.tm == nil || prev == s.bind4 {
			return nil
		}
		s.stopTM(transKill)
		if err := s.startTM(); err != nil {
			if errors.Is(err, errStay) {
				return nil
			}
			return err
		}
		return nil
	})
}

func (s *Sup) onRotate() view {
	if s.phase == phaseLogin || s.phase == phaseBoot || s.login != nil {
		s.flash = "log in first"
		return s.view()
	}
	return s.withOp(func() error {
		out, _, err := s.call(pageCLI, "ip", "rotate")
		cliText := strings.TrimSpace(s.redactText(out))
		s.flash = cliText
		if err != nil {
			return err
		}
		st, text, err := s.waitHealthy(time.Now().Add(pageCLI))
		if cliText == "" && text != "" {
			s.flash = s.redactText(text)
		}
		if err != nil {
			return err
		}
		s.noteStatus(st)
		return s.finishTunnel(true)
	})
}

func (s *Sup) onUnfav(req pageRequest) view {
	raw := strings.TrimSpace(req.Form.Get("ip"))
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		s.flash = "ip is not an address"
		return s.view()
	}
	return s.onSimple("ip", "unfav", addr.String())
}

func (s *Sup) onLogout(req pageRequest) view {
	mode := req.Form.Get("mode")
	if mode != "" && mode != "on" && mode != "off" {
		s.flash = "logout mode is empty, on, or off"
		return s.view()
	}
	s.operator = true
	s.writeStatus()
	s.stopTM(0)
	args := []string{"logout"}
	if mode != "" {
		args = append(args, mode)
	}
	out, _, err := s.call(pageCLI, args...)
	s.flash = s.redactText(out)
	if err != nil && s.flash == "" {
		s.flash = s.redactText(err.Error())
	}
	s.phase = phaseLogin
	s.loopOK = false
	s.connectState = ""
	s.exitIP = ""
	s.bind4 = ""
	s.captcha = false
	s.warnedLogin = false
	s.operator = false
	s.writeStatus()
	return s.view()
}

func (s *Sup) onChoice(req pageRequest, field string, allowed []string, cmd string) view {
	val := req.Form.Get(field)
	ok := false
	for _, a := range allowed {
		if val == a {
			ok = true
			break
		}
	}
	if !ok {
		s.flash = cmd + " " + field + " is not allowed"
		return s.view()
	}
	return s.onSimple(cmd, val)
}

func (s *Sup) onStatus() view {
	if s.phase == phaseLogin || s.phase == phaseBoot || s.login != nil {
		s.flash = "log in first"
		return s.view()
	}
	st, text, err := s.status(pageCLI)
	s.flash = strings.TrimSpace(s.redactText(text))
	if err != nil && s.flash == "" {
		s.flash = s.redactText(err.Error())
	}
	if err == nil {
		s.noteStatus(st)
	}
	return s.view()
}

func (s *Sup) onSimple(args ...string) view {
	out, _, err := s.call(pageCLI, args...)
	s.flash = s.redactText(out)
	if err != nil && s.flash == "" {
		s.flash = s.redactText(err.Error())
	}
	return s.view()
}

func (s *Sup) withOp(fn func() error) view {
	s.operator = true
	s.writeStatus()
	err := fn()
	if err != nil {
		s.stopTM(0)
		s.phase = phaseDown
		s.loopOK = false
		if s.flash == "" {
			s.flash = s.redactText(err.Error())
		}
	}
	s.operator = false
	s.writeStatus()
	return s.view()
}
