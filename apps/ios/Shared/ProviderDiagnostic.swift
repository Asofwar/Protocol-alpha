import NetworkExtension

extension Diagnostic {
    init(stop reason: NEProviderStopReason) {
        switch reason {
        case .userInitiated: self.init(.user_stopped, .info)
        case .noNetworkAvailable: self.init(.no_network, .warn)
        case .unrecoverableNetworkChange: self.init(.network_change_stop, .warn)
        case .superceded: self.init(.superseded, .warn)
        case .sleep: self.init(.sleep, .info)
        case .idleTimeout: self.init(.idle_timeout, .warn)
        case .appUpdate: self.init(.app_update, .info)
        case .configurationFailed: self.init(.configuration_failed, .error)
        case .configurationDisabled, .configurationRemoved, .providerDisabled:
            self.init(.configuration_disabled, .warn)
        case .providerFailed, .internalError: self.init(.provider_failed, .error)
        case .connectionFailed: self.init(.connection_failed, .error)
        default: self.init(.stopped, .info)
        }
    }
}
