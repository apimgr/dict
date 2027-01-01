package server

import (
	"net/http"
	"strings"
)

func (s *Server) currentTorAddress() string {
	s.databaseHealthMu.RLock()
	address := s.torAddress
	s.databaseHealthMu.RUnlock()
	return strings.ToLower(strings.TrimSpace(address))
}

func (s *Server) currentI2PAddress() string {
	s.databaseHealthMu.RLock()
	address := s.i2pAddress
	s.databaseHealthMu.RUnlock()
	return strings.ToLower(strings.TrimSpace(address))
}

func (s *Server) StartupOverlayAddresses() (string, string) {
	s.databaseHealthMu.RLock()
	defer s.databaseHealthMu.RUnlock()
	torAddress := ""
	if s.torHealth.Running {
		torAddress = strings.ToLower(strings.TrimSpace(s.torAddress))
	}
	i2pAddress := ""
	if s.i2pHealth.Running {
		i2pAddress = strings.ToLower(strings.TrimSpace(s.i2pAddress))
	}
	return torAddress, i2pAddress
}

func (s *Server) currentOverlayAddress() string {
	if address := s.currentTorAddress(); address != "" {
		return address
	}
	return s.currentI2PAddress()
}

func (s *Server) overlayAddressForRequest(r *http.Request) string {
	if r != nil {
		if s.isOverlayHost(r.Host) {
			if isOverlayHost(r.Host, s.currentI2PAddress()) {
				return s.currentI2PAddress()
			}
			return s.currentTorAddress()
		}
		if trustedProxyPeer(r.RemoteAddr, s.currentCORSSettings()) {
			if host := forwardedHost(r); s.isOverlayHost(host) {
				if isOverlayHost(host, s.currentI2PAddress()) {
					return s.currentI2PAddress()
				}
				return s.currentTorAddress()
			}
		}
	}
	return s.currentOverlayAddress()
}

func (s *Server) isOverlayRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	host := r.Host
	if s.isOverlayHost(host) {
		return true
	}
	settings := s.currentCORSSettings()
	if trustedProxyPeer(r.RemoteAddr, settings) {
		if forwarded := forwardedHost(r); forwarded != "" {
			host = forwarded
		}
	}
	return s.isOverlayHost(host)
}

func (s *Server) isOverlayHost(host string) bool {
	return isOverlayHost(host, s.currentTorAddress()) || isOverlayHost(host, s.currentI2PAddress())
}

func isOverlayHost(host, overlayAddress string) bool {
	host, _ = parseRequestHost(host)
	overlayAddress, _ = parseRequestHost(overlayAddress)
	return host != "" && overlayAddress != "" && strings.EqualFold(host, overlayAddress)
}
