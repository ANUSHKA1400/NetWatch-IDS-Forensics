class FirewallGenerator:
    """Generates dynamic Linux firewall block commands for flagged threat actors."""

    @staticmethod
    def generate_iptables_rules(alerts):
        attacker_ips = {alert['src_ip'] for alert in alerts if alert['severity'] in ['HIGH', 'CRITICAL']}
        return [f"sudo iptables -A INPUT -s {ip} -j DROP" for ip in sorted(attacker_ips)]