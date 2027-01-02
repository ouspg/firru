# firru propose -o sh: policies/r1-synthesized
#   proposals: policies/r2-tightened/ (each line's file)

# adcs-beg: policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/adcs-beg_int_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:01Z to 2024-03-07T05:59:46Z
firru set-source policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-RPC-ENDPOINT-MAPPER BEG_INT_12_WS dc1_int_beg_05_berylia_org dc2_int_beg_05_berylia_org  # narrowed observed: ANY -> [BEG_INT_12_WS, dc1_int_beg_05_berylia_org, dc2_int_beg_05_berylia_org]
firru set-action policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-tcp-HTTP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-tcp-NETBIOS-SSN-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
firru set-action policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-SMB deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-tcp-RDP deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_GT, BEG_INT_12_MGMT, MGMT_HOSTS
# firru set-action policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-tcp-WINRM-HTTP deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_GT, BEG_INT_12_MGMT, MGMT_HOSTS
firru set-action policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-WINRM-UNCONFIGURED deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-udp-NETBIOS-NS-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
# firru set-action policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-udp-NETBIOS-DGM-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
# firru set-action policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-udp-RDP deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_GT, BEG_INT_12_MGMT, MGMT_HOSTS
# firru set-action policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
# firru set-action policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-udp-LLMNR deny --log  # pinned, denied: no flows in the window; the site declares LLMNR_SOURCES_V4, LLMNR_SOURCES_V6
# firru add-term policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-egress-tcp-KERBEROS-TCP --from policies/r2-tightened/adcs-beg_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-egress-tcp-LDAP-GC --from policies/r2-tightened/adcs-beg_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-egress-tcp-LDAP-TCP --from policies/r2-tightened/adcs-beg_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/adcs-beg_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-ENDPOINT-MAPPER --from policies/r2-tightened/adcs-beg_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-SMB --from policies/r2-tightened/adcs-beg_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/adcs-beg_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-egress-udp-LDAP-UDP --from policies/r2-tightened/adcs-beg_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-egress-udp-NETBIOS-DGM-LEGACY --from policies/r2-tightened/adcs-beg_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/adcs-beg_int_beg_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/adcs-beg_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# alert-system: policies/r1-synthesized/alert-system_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/alert-system_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:07Z to 2024-03-07T05:59:59Z
# firru set-source policies/r1-synthesized/alert-system_bgp_05_berylia_org.yml allow-tcp-HTTP BGP_5_GT  # pinned, narrowed: ANY -> [BGP_5_GT]; the site scores tcp/80 (assumed: green-team activity, 6017 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/alert-system_bgp_05_berylia_org.yml allow-tcp-HTTPS BGP_5_GT  # pinned, narrowed: ANY -> [BGP_5_GT]; the site scores tcp/443 (assumed: green-team activity, 6001 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/alert-system_bgp_05_berylia_org.yml allow-tcp-TCP_5001 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/alert-system_bgp_05_berylia_org.yml allow-tcp-TCP_5002 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/alert-system_bgp_05_berylia_org.yml allow-tcp-REDIS deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/alert-system_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/alert-system_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/alert-system_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/alert-system_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/alert-system_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/alert-system_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# c4i-ads: policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml
#   proposal: policies/r2-tightened/c4i-ads_baf_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:59Z
firru set-source policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-tcp-CEPH-OSD baf_15  # narrowed observed: ANY -> [baf_15]
firru set-source policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-udp-UDP_5000 baf_15  # narrowed observed: ANY -> [baf_15]
firru set-action policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-tcp-DNS-TCP deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-tcp-RPCBIND deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-tcp-VNC deny --log  # pinned, denied: no flows in the window; the site declares BAF_15_GT, BAF_15_MGMT, MGMT_HOSTS
firru set-action policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-tcp-COCKPIT deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-tcp-TCP_9099 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-tcp-TCP_9536 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-tcp-TCP_13075 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-tcp-TCP_16567 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-tcp-K8S-NODEPORT deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-udp-DNS-UDP deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-udp-DHCP-SERVER deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-udp-RPCBIND deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-udp-UDP_5101 deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
firru set-action policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-udp-UDP_9001 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-udp-UDP_9101 deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-egress-tcp-CEPH-OSD --from policies/r2-tightened/c4i-ads_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-egress-tcp-HTTP-ALT --from policies/r2-tightened/c4i-ads_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/c4i-ads_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/c4i-ads_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/c4i-ads_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/c4i-ads_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/c4i-ads_baf_05_berylia_org.yml allow-egress-udp-UDP_5000 --from policies/r2-tightened/c4i-ads_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# cctv-ai-monitor: policies/r1-synthesized/cctv-ai-monitor_int_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/cctv-ai-monitor_int_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:57Z
firru set-action policies/r1-synthesized/cctv-ai-monitor_int_bgp_05_berylia_org.yml allow-tcp-HTTP deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/cctv-ai-monitor_int_bgp_05_berylia_org.yml allow-tcp-HTTPS deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/cctv-ai-monitor_int_bgp_05_berylia_org.yml allow-egress-tcp-DNS-TCP --from policies/r2-tightened/cctv-ai-monitor_int_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/cctv-ai-monitor_int_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/cctv-ai-monitor_int_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/cctv-ai-monitor_int_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/cctv-ai-monitor_int_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/cctv-ai-monitor_int_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/cctv-ai-monitor_int_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# dc1: policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/dc1_int_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:59Z
firru set-source policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-tcp-DNS-TCP BEG_INT_12_HOSTS mail_beg_05_berylia_org  # narrowed observed: ANY -> [BEG_INT_12_HOSTS, mail_beg_05_berylia_org]
# firru set-source policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-tcp-KERBEROS-TCP BEG_INT_12_HOSTS beg-power-ws  # pinned, narrowed: ANY -> [BEG_INT_12_HOSTS, beg-power-ws]; the site scores tcp/88 (assumed: green-team activity, 3940 answered flows in 22 of 22 hours of d1+night)
# firru add-source policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-tcp-NETBIOS-SSN-LEGACY mail_beg_05_berylia_org  # widened REVIEW: [BEG_INT_12_HOSTS] -> [mail_beg_05_berylia_org, BEG_INT_12_HOSTS]
# firru set-source policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-tcp-LDAP-TCP BEG_INT_12_HOSTS beg-power-ws mail_beg_05_berylia_org  # pinned, narrowed: ANY -> [BEG_INT_12_HOSTS, beg-power-ws, mail_beg_05_berylia_org]; the site scores tcp/389 (assumed: green-team activity, 3937 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-tcp-LDAPS BEG_INT_12_GT  # pinned, narrowed: ANY -> [BEG_INT_12_GT]; the site scores tcp/636 (assumed: green-team activity, 3937 answered flows in 22 of 22 hours of d1+night)
# firru add-source policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-AD-ADWS BEG_5_GT  # widened REVIEW: [BEG_INT_12_GT, BEG_INT_12_MGMT, MGMT_HOSTS] -> [BEG_5_GT, BEG_INT_12_GT, BEG_INT_12_MGMT, MGMT_HOSTS]
# firru set-source policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-udp-DNS-UDP BEG_5_GT BEG_INT_12_HOSTS beg-power-ws mail_beg_05_berylia_org  # pinned, narrowed: ANY -> [BEG_INT_12_HOSTS, beg-power-ws, BEG_5_GT, mail_beg_05_berylia_org]; the site scores udp/53 (assumed: green-team activity, 312174 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-udp-NTP BEG_5_GT BEG_INT_12_GT BEG_INT_12_WS mail_beg_05_berylia_org  # pinned, narrowed: ANY -> [BEG_INT_12_WS, BEG_5_GT, BEG_INT_12_GT, mail_beg_05_berylia_org]; the site scores udp/123 (assumed: green-team activity, 7994 answered flows in 22 of 22 hours of d1+night)
firru set-source policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-udp-LDAP-UDP BEG_INT_12_WS adcs-beg beg-power-ws mail_beg_05_berylia_org  # narrowed observed: ANY -> [BEG_INT_12_WS, adcs-beg, beg-power-ws, mail_beg_05_berylia_org]
firru set-action policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-tcp-KERBEROS-KPASSWD-TCP deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-RPC-HTTPS deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-tcp-LDAP-GC-SSL deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-tcp-RDP deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_GT, BEG_INT_12_MGMT, MGMT_HOSTS
firru set-action policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-WINRM-UNCONFIGURED deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-udp-KERBEROS-UDP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-udp-NETBIOS-NS-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
# firru set-action policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-udp-NETBIOS-DGM-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
firru set-action policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-udp-KERBEROS-KPASSWD-UDP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-udp-RDP deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_GT, BEG_INT_12_MGMT, MGMT_HOSTS
# firru set-action policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
# firru set-action policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-udp-LLMNR deny --log  # pinned, denied: no flows in the window; the site declares LLMNR_SOURCES_V4, LLMNR_SOURCES_V6
# firru add-term policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-egress-tcp-DNS-TCP --from policies/r2-tightened/dc1_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/dc1_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-ENDPOINT-MAPPER --from policies/r2-tightened/dc1_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/dc1_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-egress-udp-NETBIOS-DGM-LEGACY --from policies/r2-tightened/dc1_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/dc1_int_beg_05_berylia_org.yml allow-egress-udp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/dc1_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# dc2: policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/dc2_int_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:59Z
firru set-source policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-tcp-DNS-TCP BEG_INT_12_HOSTS mail_beg_05_berylia_org  # narrowed observed: ANY -> [BEG_INT_12_HOSTS, mail_beg_05_berylia_org]
# firru set-source policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-tcp-KERBEROS-TCP BEG_INT_12_HOSTS beg-power-ws  # pinned, narrowed: ANY -> [BEG_INT_12_HOSTS, beg-power-ws]; the site scores tcp/88 (assumed: green-team activity, 3937 answered flows in 22 of 22 hours of d1+night)
# firru add-source policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-tcp-NETBIOS-SSN-LEGACY mail_beg_05_berylia_org  # widened REVIEW: [BEG_INT_12_HOSTS] -> [mail_beg_05_berylia_org, BEG_INT_12_HOSTS]
# firru set-source policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-tcp-LDAP-TCP BEG_INT_12_HOSTS beg-power-ws mail_beg_05_berylia_org  # pinned, narrowed: ANY -> [BEG_INT_12_HOSTS, beg-power-ws, mail_beg_05_berylia_org]; the site scores tcp/389 (assumed: green-team activity, 3934 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-tcp-LDAPS BEG_INT_12_GT  # pinned, narrowed: ANY -> [BEG_INT_12_GT]; the site scores tcp/636 (assumed: green-team activity, 3936 answered flows in 22 of 22 hours of d1+night)
# firru add-source policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-AD-ADWS BEG_5_GT  # widened REVIEW: [BEG_INT_12_GT, BEG_INT_12_MGMT, MGMT_HOSTS] -> [BEG_5_GT, BEG_INT_12_GT, BEG_INT_12_MGMT, MGMT_HOSTS]
# firru set-source policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-udp-DNS-UDP BEG_5_GT BEG_INT_12_HOSTS beg-power-ws mail_beg_05_berylia_org  # pinned, narrowed: ANY -> [BEG_INT_12_HOSTS, beg-power-ws, BEG_5_GT, mail_beg_05_berylia_org]; the site scores udp/53 (assumed: green-team activity, 34609 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-udp-NTP BEG_5_GT BEG_INT_12_GT BEG_INT_12_WS adcs-beg  # pinned, narrowed: ANY -> [BEG_INT_12_WS, adcs-beg, BEG_5_GT, BEG_INT_12_GT]; the site scores udp/123 (assumed: green-team activity, 7995 answered flows in 22 of 22 hours of d1+night)
firru set-source policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-udp-LDAP-UDP BEG_INT_12_WS adcs-beg beg-power-ws mail_beg_05_berylia_org  # narrowed observed: ANY -> [BEG_INT_12_WS, adcs-beg, beg-power-ws, mail_beg_05_berylia_org]
firru set-action policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-tcp-KERBEROS-KPASSWD-TCP deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-RPC-HTTPS deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-tcp-LDAP-GC-SSL deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-tcp-RDP deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_GT, BEG_INT_12_MGMT, MGMT_HOSTS
firru set-action policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-WINRM-UNCONFIGURED deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-udp-KERBEROS-UDP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-udp-NETBIOS-NS-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
# firru set-action policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-udp-NETBIOS-DGM-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
firru set-action policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-udp-KERBEROS-KPASSWD-UDP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-udp-RDP deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_GT, BEG_INT_12_MGMT, MGMT_HOSTS
# firru set-action policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
# firru set-action policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-udp-LLMNR deny --log  # pinned, denied: no flows in the window; the site declares LLMNR_SOURCES_V4, LLMNR_SOURCES_V6
# firru add-term policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-egress-tcp-DNS-TCP --from policies/r2-tightened/dc2_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-egress-tcp-LDAP-TCP --from policies/r2-tightened/dc2_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/dc2_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-ENDPOINT-MAPPER --from policies/r2-tightened/dc2_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-SMB --from policies/r2-tightened/dc2_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/dc2_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-egress-udp-NETBIOS-DGM-LEGACY --from policies/r2-tightened/dc2_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/dc2_int_beg_05_berylia_org.yml allow-egress-udp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/dc2_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# entry: policies/r1-synthesized/entry_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/entry_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:55Z
# firru set-source policies/r1-synthesized/entry_bgp_05_berylia_org.yml allow-tcp-HTTP BGP_5_GT  # pinned, narrowed: ANY -> [BGP_5_GT]; the site scores tcp/80 (assumed: green-team activity, 6007 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/entry_bgp_05_berylia_org.yml allow-tcp-HTTPS BGP_5_GT  # pinned, narrowed: ANY -> [BGP_5_GT]; the site scores tcp/443 (assumed: green-team activity, 6000 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/entry_bgp_05_berylia_org.yml allow-tcp-MYSQL deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/entry_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/entry_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/entry_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/entry_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/entry_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/entry_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# fiveg-ue-bgp01: policies/r1-synthesized/fiveg-ue-bgp01_sac_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/fiveg-ue-bgp01_sac_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:24Z to 2024-03-07T05:59:33Z
# firru add-source policies/r1-synthesized/fiveg-ue-bgp01_sac_bgp_05_berylia_org.yml allow-tcp-SSH BGP_INT_GT  # widened REVIEW: [MGMT_HOSTS] -> [BGP_INT_GT, MGMT_HOSTS]

# fiveg-ue-bgp02: policies/r1-synthesized/fiveg-ue-bgp02_sac_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/fiveg-ue-bgp02_sac_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:26Z to 2024-03-07T05:59:35Z
# firru add-source policies/r1-synthesized/fiveg-ue-bgp02_sac_bgp_05_berylia_org.yml allow-tcp-SSH BGP_INT_GT  # widened REVIEW: [MGMT_HOSTS] -> [BGP_INT_GT, MGMT_HOSTS]

# fiveg-ue-bgp03: policies/r1-synthesized/fiveg-ue-bgp03_sac_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/fiveg-ue-bgp03_sac_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:02Z to 2024-03-07T05:59:10Z
# firru add-source policies/r1-synthesized/fiveg-ue-bgp03_sac_bgp_05_berylia_org.yml allow-tcp-SSH BGP_INT_GT  # widened REVIEW: [MGMT_HOSTS] -> [BGP_INT_GT, MGMT_HOSTS]

# gas-historian: policies/r1-synthesized/gas-historian_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/gas-historian_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:20Z to 2024-03-07T05:59:57Z
# firru set-action policies/r1-synthesized/gas-historian_beg_05_berylia_org.yml allow-tcp-MYSQL deny --log  # pinned, denied: no flows in the window; the site scores tcp/3306 (assumed: green-team activity, 147 answered flows in 3 of 22 hours of d1+night)
# firru set-action policies/r1-synthesized/gas-historian_beg_05_berylia_org.yml allow-tcp-RDP deny --log  # pinned, denied: no flows in the window; the site declares BEG_17_GT, BEG_17_MGMT, MGMT_HOSTS
# firru set-action policies/r1-synthesized/gas-historian_beg_05_berylia_org.yml allow-tcp-HTTP-ALT deny --log  # pinned, denied: no flows in the window; the site scores tcp/8080 (assumed: green-team activity, 281 answered flows in 3 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/gas-historian_beg_05_berylia_org.yml allow-tcp-MYSQL-X deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/gas-historian_beg_05_berylia_org.yml allow-udp-IPP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/gas-historian_beg_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
# firru add-term policies/r1-synthesized/gas-historian_beg_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/gas-historian_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/gas-historian_beg_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/gas-historian_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/gas-historian_beg_05_berylia_org.yml allow-egress-tcp-TCP_4506 --from policies/r2-tightened/gas-historian_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/gas-historian_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/gas-historian_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# gas-hmi: policies/r1-synthesized/gas-hmi_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/gas-hmi_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:01Z to 2024-03-07T05:59:55Z
# firru set-source policies/r1-synthesized/gas-hmi_beg_05_berylia_org.yml allow-tcp-TCP_3000 BEG_17_GT  # pinned, narrowed: ANY -> [BEG_17_GT]; the site scores tcp/3000 (assumed: green-team activity, 2077 answered flows in 16 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/gas-hmi_beg_05_berylia_org.yml allow-tcp-TCP_8000 BEG_17_GT  # pinned, widened: ANY_V4 -> [BEG_17_GT]; the site scores tcp/8000 (assumed: green-team activity, 2077 answered flows in 16 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/gas-hmi_beg_05_berylia_org.yml allow-tcp-TCP_12349 BEG_17_GT  # pinned, widened: ANY_V4 -> [BEG_17_GT]; the site scores tcp/12349 (assumed: green-team activity, 2076 answered flows in 16 of 22 hours of d1+night)
# firru set-action policies/r1-synthesized/gas-hmi_beg_05_berylia_org.yml allow-tcp-RDP deny --log  # pinned, denied: no flows in the window; the site declares BEG_17_GT, BEG_17_MGMT, MGMT_HOSTS
firru set-action policies/r1-synthesized/gas-hmi_beg_05_berylia_org.yml allow-udp-IPP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/gas-hmi_beg_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
# firru add-term policies/r1-synthesized/gas-hmi_beg_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/gas-hmi_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/gas-hmi_beg_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/gas-hmi_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/gas-hmi_beg_05_berylia_org.yml allow-egress-tcp-TCP_4506 --from policies/r2-tightened/gas-hmi_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/gas-hmi_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/gas-hmi_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# hq-gsc01: policies/r1-synthesized/hq-gsc01_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/hq-gsc01_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:59Z
# firru add-source policies/r1-synthesized/hq-gsc01_bgp_05_berylia_org.yml allow-tcp-SSH BGP_INT_GT  # widened REVIEW: [BGP_20_GT, BGP_20_MGMT, MGMT_HOSTS] -> [BGP_20_GT, BGP_INT_GT, BGP_20_MGMT, MGMT_HOSTS]
# firru set-source policies/r1-synthesized/hq-gsc01_bgp_05_berylia_org.yml allow-tcp-HTTP-ALT BGP_20_GT  # pinned, narrowed: ANY -> [BGP_20_GT]; the site scores tcp/8080 (assumed: green-team activity, 3022 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/hq-gsc01_bgp_05_berylia_org.yml allow-tcp-TCP_4532 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc01_bgp_05_berylia_org.yml allow-tcp-TCP_4533 deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/hq-gsc01_bgp_05_berylia_org.yml allow-tcp-VNC deny --log  # pinned, denied: no flows in the window; the site declares BGP_20_GT, BGP_20_MGMT, MGMT_HOSTS
firru set-action policies/r1-synthesized/hq-gsc01_bgp_05_berylia_org.yml allow-tcp-TCP_9000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc01_bgp_05_berylia_org.yml allow-tcp-TCP_19000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc01_bgp_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/hq-gsc01_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/hq-gsc01_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc01_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/hq-gsc01_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc01_bgp_05_berylia_org.yml allow-egress-tcp-TCP_4532 --from policies/r2-tightened/hq-gsc01_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc01_bgp_05_berylia_org.yml allow-egress-tcp-TCP_4533 --from policies/r2-tightened/hq-gsc01_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc01_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/hq-gsc01_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc01_bgp_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/hq-gsc01_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# hq-gsc02: policies/r1-synthesized/hq-gsc02_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/hq-gsc02_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:01Z to 2024-03-07T05:59:59Z
# firru add-source policies/r1-synthesized/hq-gsc02_bgp_05_berylia_org.yml allow-tcp-SSH BGP_INT_GT  # widened REVIEW: [BGP_20_GT, BGP_20_MGMT, MGMT_HOSTS] -> [BGP_20_GT, BGP_INT_GT, BGP_20_MGMT, MGMT_HOSTS]
# firru set-source policies/r1-synthesized/hq-gsc02_bgp_05_berylia_org.yml allow-tcp-HTTP-ALT BGP_20_GT  # pinned, narrowed: ANY -> [BGP_20_GT]; the site scores tcp/8080 (assumed: green-team activity, 3017 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/hq-gsc02_bgp_05_berylia_org.yml allow-tcp-TCP_4532 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc02_bgp_05_berylia_org.yml allow-tcp-TCP_4533 deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/hq-gsc02_bgp_05_berylia_org.yml allow-tcp-VNC deny --log  # pinned, denied: no flows in the window; the site declares BGP_20_GT, BGP_20_MGMT, MGMT_HOSTS
firru set-action policies/r1-synthesized/hq-gsc02_bgp_05_berylia_org.yml allow-tcp-TCP_9000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc02_bgp_05_berylia_org.yml allow-tcp-TCP_19000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc02_bgp_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/hq-gsc02_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/hq-gsc02_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc02_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/hq-gsc02_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc02_bgp_05_berylia_org.yml allow-egress-tcp-TCP_4532 --from policies/r2-tightened/hq-gsc02_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc02_bgp_05_berylia_org.yml allow-egress-tcp-TCP_4533 --from policies/r2-tightened/hq-gsc02_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc02_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/hq-gsc02_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc02_bgp_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/hq-gsc02_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# hq-gsc03: policies/r1-synthesized/hq-gsc03_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/hq-gsc03_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:01Z to 2024-03-07T05:59:58Z
# firru add-source policies/r1-synthesized/hq-gsc03_bgp_05_berylia_org.yml allow-tcp-SSH BGP_INT_GT  # widened REVIEW: [BGP_20_GT, BGP_20_MGMT, MGMT_HOSTS] -> [BGP_20_GT, BGP_INT_GT, BGP_20_MGMT, MGMT_HOSTS]
# firru set-source policies/r1-synthesized/hq-gsc03_bgp_05_berylia_org.yml allow-tcp-HTTP-ALT BGP_20_GT  # pinned, narrowed: ANY -> [BGP_20_GT]; the site scores tcp/8080 (assumed: green-team activity, 3013 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/hq-gsc03_bgp_05_berylia_org.yml allow-tcp-TCP_4532 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc03_bgp_05_berylia_org.yml allow-tcp-TCP_4533 deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/hq-gsc03_bgp_05_berylia_org.yml allow-tcp-VNC deny --log  # pinned, denied: no flows in the window; the site declares BGP_20_GT, BGP_20_MGMT, MGMT_HOSTS
firru set-action policies/r1-synthesized/hq-gsc03_bgp_05_berylia_org.yml allow-tcp-TCP_9000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc03_bgp_05_berylia_org.yml allow-tcp-TCP_19000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc03_bgp_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/hq-gsc03_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/hq-gsc03_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc03_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/hq-gsc03_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc03_bgp_05_berylia_org.yml allow-egress-tcp-TCP_4532 --from policies/r2-tightened/hq-gsc03_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc03_bgp_05_berylia_org.yml allow-egress-tcp-TCP_4533 --from policies/r2-tightened/hq-gsc03_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc03_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/hq-gsc03_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc03_bgp_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/hq-gsc03_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# hq-gsc04: policies/r1-synthesized/hq-gsc04_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/hq-gsc04_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:59Z
# firru add-source policies/r1-synthesized/hq-gsc04_bgp_05_berylia_org.yml allow-tcp-SSH BGP_INT_GT  # widened REVIEW: [BGP_20_GT, BGP_20_MGMT, MGMT_HOSTS] -> [BGP_20_GT, BGP_INT_GT, BGP_20_MGMT, MGMT_HOSTS]
# firru set-source policies/r1-synthesized/hq-gsc04_bgp_05_berylia_org.yml allow-tcp-HTTP-ALT BGP_20_GT  # pinned, narrowed: ANY -> [BGP_20_GT]; the site scores tcp/8080 (assumed: green-team activity, 3018 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/hq-gsc04_bgp_05_berylia_org.yml allow-tcp-TCP_4532 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc04_bgp_05_berylia_org.yml allow-tcp-TCP_4533 deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/hq-gsc04_bgp_05_berylia_org.yml allow-tcp-VNC deny --log  # pinned, denied: no flows in the window; the site declares BGP_20_GT, BGP_20_MGMT, MGMT_HOSTS
firru set-action policies/r1-synthesized/hq-gsc04_bgp_05_berylia_org.yml allow-tcp-TCP_9000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc04_bgp_05_berylia_org.yml allow-tcp-TCP_19000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc04_bgp_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/hq-gsc04_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/hq-gsc04_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc04_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/hq-gsc04_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc04_bgp_05_berylia_org.yml allow-egress-tcp-TCP_4532 --from policies/r2-tightened/hq-gsc04_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc04_bgp_05_berylia_org.yml allow-egress-tcp-TCP_4533 --from policies/r2-tightened/hq-gsc04_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc04_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/hq-gsc04_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc04_bgp_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/hq-gsc04_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# hq-gsc05: policies/r1-synthesized/hq-gsc05_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/hq-gsc05_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:01Z to 2024-03-07T05:59:57Z
# firru add-source policies/r1-synthesized/hq-gsc05_bgp_05_berylia_org.yml allow-tcp-SSH BGP_INT_GT  # widened REVIEW: [BGP_20_GT, BGP_20_MGMT, MGMT_HOSTS] -> [BGP_20_GT, BGP_INT_GT, BGP_20_MGMT, MGMT_HOSTS]
# firru set-source policies/r1-synthesized/hq-gsc05_bgp_05_berylia_org.yml allow-tcp-HTTP-ALT BGP_20_GT  # pinned, narrowed: ANY -> [BGP_20_GT]; the site scores tcp/8080 (assumed: green-team activity, 3023 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/hq-gsc05_bgp_05_berylia_org.yml allow-tcp-TCP_4532 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc05_bgp_05_berylia_org.yml allow-tcp-TCP_4533 deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/hq-gsc05_bgp_05_berylia_org.yml allow-tcp-VNC deny --log  # pinned, denied: no flows in the window; the site declares BGP_20_GT, BGP_20_MGMT, MGMT_HOSTS
firru set-action policies/r1-synthesized/hq-gsc05_bgp_05_berylia_org.yml allow-tcp-TCP_9000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc05_bgp_05_berylia_org.yml allow-tcp-TCP_19000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc05_bgp_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/hq-gsc05_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/hq-gsc05_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc05_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/hq-gsc05_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc05_bgp_05_berylia_org.yml allow-egress-tcp-TCP_4532 --from policies/r2-tightened/hq-gsc05_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc05_bgp_05_berylia_org.yml allow-egress-tcp-TCP_4533 --from policies/r2-tightened/hq-gsc05_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc05_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/hq-gsc05_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc05_bgp_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/hq-gsc05_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# hq-gsc06: policies/r1-synthesized/hq-gsc06_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/hq-gsc06_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:58Z
# firru add-source policies/r1-synthesized/hq-gsc06_bgp_05_berylia_org.yml allow-tcp-SSH BGP_INT_GT  # widened REVIEW: [BGP_20_GT, BGP_20_MGMT, MGMT_HOSTS] -> [BGP_20_GT, BGP_INT_GT, BGP_20_MGMT, MGMT_HOSTS]
# firru set-source policies/r1-synthesized/hq-gsc06_bgp_05_berylia_org.yml allow-tcp-HTTP-ALT BGP_20_GT  # pinned, narrowed: ANY -> [BGP_20_GT]; the site scores tcp/8080 (assumed: green-team activity, 3020 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/hq-gsc06_bgp_05_berylia_org.yml allow-tcp-TCP_4532 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc06_bgp_05_berylia_org.yml allow-tcp-TCP_4533 deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/hq-gsc06_bgp_05_berylia_org.yml allow-tcp-VNC deny --log  # pinned, denied: no flows in the window; the site declares BGP_20_GT, BGP_20_MGMT, MGMT_HOSTS
firru set-action policies/r1-synthesized/hq-gsc06_bgp_05_berylia_org.yml allow-tcp-TCP_9000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc06_bgp_05_berylia_org.yml allow-tcp-TCP_19000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc06_bgp_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/hq-gsc06_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/hq-gsc06_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc06_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/hq-gsc06_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc06_bgp_05_berylia_org.yml allow-egress-tcp-TCP_4532 --from policies/r2-tightened/hq-gsc06_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc06_bgp_05_berylia_org.yml allow-egress-tcp-TCP_4533 --from policies/r2-tightened/hq-gsc06_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc06_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/hq-gsc06_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc06_bgp_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/hq-gsc06_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# hq-gsc07: policies/r1-synthesized/hq-gsc07_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/hq-gsc07_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:59Z
# firru add-source policies/r1-synthesized/hq-gsc07_bgp_05_berylia_org.yml allow-tcp-SSH BGP_INT_GT  # widened REVIEW: [BGP_20_GT, BGP_20_MGMT, MGMT_HOSTS] -> [BGP_20_GT, BGP_INT_GT, BGP_20_MGMT, MGMT_HOSTS]
# firru set-source policies/r1-synthesized/hq-gsc07_bgp_05_berylia_org.yml allow-tcp-HTTP-ALT BGP_20_GT  # pinned, narrowed: ANY -> [BGP_20_GT]; the site scores tcp/8080 (assumed: green-team activity, 3030 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/hq-gsc07_bgp_05_berylia_org.yml allow-tcp-TCP_4532 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc07_bgp_05_berylia_org.yml allow-tcp-TCP_4533 deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/hq-gsc07_bgp_05_berylia_org.yml allow-tcp-VNC deny --log  # pinned, denied: no flows in the window; the site declares BGP_20_GT, BGP_20_MGMT, MGMT_HOSTS
firru set-action policies/r1-synthesized/hq-gsc07_bgp_05_berylia_org.yml allow-tcp-TCP_9000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc07_bgp_05_berylia_org.yml allow-tcp-TCP_19000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc07_bgp_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/hq-gsc07_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/hq-gsc07_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc07_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/hq-gsc07_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc07_bgp_05_berylia_org.yml allow-egress-tcp-TCP_4532 --from policies/r2-tightened/hq-gsc07_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc07_bgp_05_berylia_org.yml allow-egress-tcp-TCP_4533 --from policies/r2-tightened/hq-gsc07_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc07_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/hq-gsc07_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc07_bgp_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/hq-gsc07_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# hq-gsc08: policies/r1-synthesized/hq-gsc08_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/hq-gsc08_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:01Z to 2024-03-07T05:59:57Z
# firru add-source policies/r1-synthesized/hq-gsc08_bgp_05_berylia_org.yml allow-tcp-SSH BGP_INT_GT  # widened REVIEW: [BGP_20_GT, BGP_20_MGMT, MGMT_HOSTS] -> [BGP_20_GT, BGP_INT_GT, BGP_20_MGMT, MGMT_HOSTS]
# firru set-source policies/r1-synthesized/hq-gsc08_bgp_05_berylia_org.yml allow-tcp-HTTP-ALT BGP_20_GT  # pinned, narrowed: ANY -> [BGP_20_GT]; the site scores tcp/8080 (assumed: green-team activity, 3023 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/hq-gsc08_bgp_05_berylia_org.yml allow-tcp-TCP_4532 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc08_bgp_05_berylia_org.yml allow-tcp-TCP_4533 deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/hq-gsc08_bgp_05_berylia_org.yml allow-tcp-VNC deny --log  # pinned, denied: no flows in the window; the site declares BGP_20_GT, BGP_20_MGMT, MGMT_HOSTS
firru set-action policies/r1-synthesized/hq-gsc08_bgp_05_berylia_org.yml allow-tcp-TCP_9000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc08_bgp_05_berylia_org.yml allow-tcp-TCP_19000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc08_bgp_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/hq-gsc08_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/hq-gsc08_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc08_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/hq-gsc08_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc08_bgp_05_berylia_org.yml allow-egress-tcp-TCP_4532 --from policies/r2-tightened/hq-gsc08_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc08_bgp_05_berylia_org.yml allow-egress-tcp-TCP_4533 --from policies/r2-tightened/hq-gsc08_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc08_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/hq-gsc08_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc08_bgp_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/hq-gsc08_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# hq-gsc09: policies/r1-synthesized/hq-gsc09_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/hq-gsc09_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:56Z
# firru add-source policies/r1-synthesized/hq-gsc09_bgp_05_berylia_org.yml allow-tcp-SSH BGP_INT_GT  # widened REVIEW: [BGP_20_GT, BGP_20_MGMT, MGMT_HOSTS] -> [BGP_20_GT, BGP_INT_GT, BGP_20_MGMT, MGMT_HOSTS]
# firru set-source policies/r1-synthesized/hq-gsc09_bgp_05_berylia_org.yml allow-tcp-HTTP-ALT BGP_20_GT  # pinned, narrowed: ANY -> [BGP_20_GT]; the site scores tcp/8080 (assumed: green-team activity, 3009 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/hq-gsc09_bgp_05_berylia_org.yml allow-tcp-TCP_4532 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc09_bgp_05_berylia_org.yml allow-tcp-TCP_4533 deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/hq-gsc09_bgp_05_berylia_org.yml allow-tcp-VNC deny --log  # pinned, denied: no flows in the window; the site declares BGP_20_GT, BGP_20_MGMT, MGMT_HOSTS
firru set-action policies/r1-synthesized/hq-gsc09_bgp_05_berylia_org.yml allow-tcp-TCP_9000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc09_bgp_05_berylia_org.yml allow-tcp-TCP_19000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/hq-gsc09_bgp_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/hq-gsc09_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/hq-gsc09_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc09_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/hq-gsc09_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc09_bgp_05_berylia_org.yml allow-egress-tcp-TCP_4532 --from policies/r2-tightened/hq-gsc09_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc09_bgp_05_berylia_org.yml allow-egress-tcp-TCP_4533 --from policies/r2-tightened/hq-gsc09_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc09_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/hq-gsc09_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/hq-gsc09_bgp_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/hq-gsc09_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# imagery: policies/r1-synthesized/imagery_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/imagery_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:55Z
# firru set-source policies/r1-synthesized/imagery_bgp_05_berylia_org.yml allow-tcp-HTTP BGP_5_GT  # pinned, narrowed: ANY -> [BGP_5_GT]; the site scores tcp/80 (assumed: green-team activity, 5115 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/imagery_bgp_05_berylia_org.yml allow-tcp-HTTPS BGP_5_GT  # pinned, narrowed: ANY -> [BGP_5_GT]; the site scores tcp/443 (assumed: green-team activity, 5104 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/imagery_bgp_05_berylia_org.yml allow-tcp-TCP_18336 deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/imagery_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/imagery_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/imagery_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/imagery_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/imagery_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/imagery_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# inventory: policies/r1-synthesized/inventory_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/inventory_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:59Z
# firru set-source policies/r1-synthesized/inventory_beg_05_berylia_org.yml allow-tcp-HTTP BEG_5_GT  # pinned, narrowed: ANY -> [BEG_5_GT]; the site scores tcp/80 (assumed: green-team activity, 6092 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/inventory_beg_05_berylia_org.yml allow-tcp-HTTPS BEG_5_GT  # pinned, narrowed: ANY -> [BEG_5_GT]; the site scores tcp/443 (assumed: green-team activity, 6067 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/inventory_beg_05_berylia_org.yml allow-tcp-MYSQL deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/inventory_beg_05_berylia_org.yml allow-tcp-REDIS deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/inventory_beg_05_berylia_org.yml allow-tcp-MYSQL-X deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/inventory_beg_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/inventory_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/inventory_beg_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/inventory_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/inventory_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/inventory_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/inventory_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/inventory_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# k8s-control-plane: policies/r1-synthesized/k8s-control-plane_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/k8s-control-plane_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:59Z
firru set-source policies/r1-synthesized/k8s-control-plane_beg_05_berylia_org.yml allow-tcp-BGP k8s-worker01 k8s-worker02 k8s-worker03 k8s-worker04  # narrowed observed: ANY -> [k8s-worker01, k8s-worker02, k8s-worker03, k8s-worker04]
# firru set-source policies/r1-synthesized/k8s-control-plane_beg_05_berylia_org.yml allow-tcp-METALLB-MEMBERLIST k8s-worker01 k8s-worker02 k8s-worker03 k8s-worker04  # widened REVIEW: ANY_V4 -> [k8s-worker01, k8s-worker02, k8s-worker03, k8s-worker04]
firru set-source policies/r1-synthesized/k8s-control-plane_beg_05_berylia_org.yml allow-tcp-NODE-EXPORTER k8s-worker02_beg_05_berylia_org  # narrowed observed: ANY -> [k8s-worker02_beg_05_berylia_org]
firru set-source policies/r1-synthesized/k8s-control-plane_beg_05_berylia_org.yml allow-tcp-K8S-KUBELET k8s-worker02_beg_05_berylia_org  # narrowed observed: ANY -> [k8s-worker02_beg_05_berylia_org]
# firru set-source policies/r1-synthesized/k8s-control-plane_beg_05_berylia_org.yml allow-udp-METALLB-MEMBERLIST k8s-worker01 k8s-worker02 k8s-worker03 k8s-worker04  # widened REVIEW: ANY_V4 -> [k8s-worker01, k8s-worker02, k8s-worker03, k8s-worker04]
firru set-action policies/r1-synthesized/k8s-control-plane_beg_05_berylia_org.yml allow-tcp-ETCD-CLIENT deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/k8s-control-plane_beg_05_berylia_org.yml allow-tcp-ETCD-PEER deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/k8s-control-plane_beg_05_berylia_org.yml allow-tcp-METALLB-METRICS deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/k8s-control-plane_beg_05_berylia_org.yml allow-tcp-K8S-KUBE-PROXY deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/k8s-control-plane_beg_05_berylia_org.yml allow-egress-tcp-CEPH-OSD --from policies/r2-tightened/k8s-control-plane_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-control-plane_beg_05_berylia_org.yml allow-egress-tcp-DOCKER-SWARM --from policies/r2-tightened/k8s-control-plane_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-control-plane_beg_05_berylia_org.yml allow-egress-tcp-K8S-NODEPORT --from policies/r2-tightened/k8s-control-plane_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-control-plane_beg_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/k8s-control-plane_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-control-plane_beg_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/k8s-control-plane_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-control-plane_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/k8s-control-plane_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-control-plane_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/k8s-control-plane_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-control-plane_beg_05_berylia_org.yml allow-egress-udp-DOCKER-SWARM --from policies/r2-tightened/k8s-control-plane_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# k8s-worker01: policies/r1-synthesized/k8s-worker01_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/k8s-worker01_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:57Z
firru set-source policies/r1-synthesized/k8s-worker01_beg_05_berylia_org.yml allow-tcp-BGP k8s-worker02 k8s-worker03 k8s-worker04  # narrowed observed: ANY -> [k8s-worker02, k8s-worker03, k8s-worker04]
# firru set-source policies/r1-synthesized/k8s-worker01_beg_05_berylia_org.yml allow-tcp-METALLB-MEMBERLIST k8s-control-plane k8s-worker02 k8s-worker03 k8s-worker04  # widened REVIEW: ANY_V4 -> [k8s-control-plane, k8s-worker02, k8s-worker03, k8s-worker04]
firru set-source policies/r1-synthesized/k8s-worker01_beg_05_berylia_org.yml allow-tcp-NODE-EXPORTER k8s-worker02_beg_05_berylia_org  # narrowed observed: ANY -> [k8s-worker02_beg_05_berylia_org]
firru set-source policies/r1-synthesized/k8s-worker01_beg_05_berylia_org.yml allow-tcp-K8S-KUBELET k8s-worker02_beg_05_berylia_org  # narrowed observed: ANY -> [k8s-worker02_beg_05_berylia_org]
# firru set-source policies/r1-synthesized/k8s-worker01_beg_05_berylia_org.yml allow-udp-METALLB-MEMBERLIST k8s-control-plane k8s-worker02 k8s-worker03 k8s-worker04  # widened REVIEW: ANY_V4 -> [k8s-control-plane, k8s-worker02, k8s-worker03, k8s-worker04]
firru set-action policies/r1-synthesized/k8s-worker01_beg_05_berylia_org.yml allow-tcp-METALLB-METRICS deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/k8s-worker01_beg_05_berylia_org.yml allow-tcp-K8S-KUBE-PROXY deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/k8s-worker01_beg_05_berylia_org.yml allow-egress-tcp-BGP --from policies/r2-tightened/k8s-worker01_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker01_beg_05_berylia_org.yml allow-egress-tcp-DNS-TCP --from policies/r2-tightened/k8s-worker01_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker01_beg_05_berylia_org.yml allow-egress-tcp-DOCKER-SWARM --from policies/r2-tightened/k8s-worker01_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker01_beg_05_berylia_org.yml allow-egress-tcp-K8S-API-SERVER --from policies/r2-tightened/k8s-worker01_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker01_beg_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/k8s-worker01_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker01_beg_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/k8s-worker01_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker01_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/k8s-worker01_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker01_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/k8s-worker01_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker01_beg_05_berylia_org.yml allow-egress-udp-DOCKER-SWARM --from policies/r2-tightened/k8s-worker01_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# k8s-worker02: policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/k8s-worker02_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:57Z
firru set-source policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-tcp-BGP k8s-worker03 k8s-worker04  # narrowed observed: ANY -> [k8s-worker03, k8s-worker04]
# firru set-source policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-tcp-METALLB-MEMBERLIST k8s-control-plane k8s-worker01 k8s-worker03 k8s-worker04  # widened REVIEW: ANY_V4 -> [k8s-control-plane, k8s-worker01, k8s-worker03, k8s-worker04]
# firru set-source policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-udp-METALLB-MEMBERLIST k8s-control-plane k8s-worker01 k8s-worker03 k8s-worker04  # widened REVIEW: ANY_V4 -> [k8s-control-plane, k8s-worker01, k8s-worker03, k8s-worker04]
firru set-action policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-tcp-METALLB-METRICS deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-tcp-NODE-EXPORTER deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-tcp-K8S-KUBELET deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-tcp-K8S-KUBE-PROXY deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-egress-tcp-BGP --from policies/r2-tightened/k8s-worker02_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-egress-tcp-DOCKER-SWARM --from policies/r2-tightened/k8s-worker02_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-egress-tcp-ETCD-METRICS --from policies/r2-tightened/k8s-worker02_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-egress-tcp-K8S-API-SERVER --from policies/r2-tightened/k8s-worker02_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-egress-tcp-K8S-CONTROLLER-MANAGER --from policies/r2-tightened/k8s-worker02_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-egress-tcp-K8S-KUBELET --from policies/r2-tightened/k8s-worker02_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-egress-tcp-K8S-SCHEDULER --from policies/r2-tightened/k8s-worker02_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-egress-tcp-NODE-EXPORTER --from policies/r2-tightened/k8s-worker02_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/k8s-worker02_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/k8s-worker02_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/k8s-worker02_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/k8s-worker02_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker02_beg_05_berylia_org.yml allow-egress-udp-DOCKER-SWARM --from policies/r2-tightened/k8s-worker02_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# k8s-worker03: policies/r1-synthesized/k8s-worker03_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/k8s-worker03_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:59Z
firru set-source policies/r1-synthesized/k8s-worker03_beg_05_berylia_org.yml allow-tcp-BGP k8s-worker04_beg_05_berylia_org  # narrowed observed: ANY -> [k8s-worker04_beg_05_berylia_org]
# firru set-source policies/r1-synthesized/k8s-worker03_beg_05_berylia_org.yml allow-tcp-METALLB-MEMBERLIST k8s-control-plane k8s-worker01 k8s-worker02 k8s-worker04  # widened REVIEW: ANY_V4 -> [k8s-control-plane, k8s-worker01, k8s-worker02, k8s-worker04]
firru set-source policies/r1-synthesized/k8s-worker03_beg_05_berylia_org.yml allow-tcp-NODE-EXPORTER k8s-worker02_beg_05_berylia_org  # narrowed observed: ANY -> [k8s-worker02_beg_05_berylia_org]
firru set-source policies/r1-synthesized/k8s-worker03_beg_05_berylia_org.yml allow-tcp-K8S-KUBELET k8s-worker02_beg_05_berylia_org  # narrowed observed: ANY -> [k8s-worker02_beg_05_berylia_org]
# firru set-source policies/r1-synthesized/k8s-worker03_beg_05_berylia_org.yml allow-udp-METALLB-MEMBERLIST k8s-control-plane k8s-worker01 k8s-worker02 k8s-worker04  # widened REVIEW: ANY_V4 -> [k8s-control-plane, k8s-worker01, k8s-worker02, k8s-worker04]
firru set-action policies/r1-synthesized/k8s-worker03_beg_05_berylia_org.yml allow-tcp-METALLB-METRICS deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/k8s-worker03_beg_05_berylia_org.yml allow-tcp-K8S-KUBE-PROXY deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/k8s-worker03_beg_05_berylia_org.yml allow-egress-tcp-BGP --from policies/r2-tightened/k8s-worker03_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker03_beg_05_berylia_org.yml allow-egress-tcp-DOCKER-SWARM --from policies/r2-tightened/k8s-worker03_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker03_beg_05_berylia_org.yml allow-egress-tcp-K8S-API-SERVER --from policies/r2-tightened/k8s-worker03_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker03_beg_05_berylia_org.yml allow-egress-tcp-K8S-NODEPORT --from policies/r2-tightened/k8s-worker03_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker03_beg_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/k8s-worker03_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker03_beg_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/k8s-worker03_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker03_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/k8s-worker03_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker03_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/k8s-worker03_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker03_beg_05_berylia_org.yml allow-egress-udp-DOCKER-SWARM --from policies/r2-tightened/k8s-worker03_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# k8s-worker04: policies/r1-synthesized/k8s-worker04_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/k8s-worker04_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:01Z to 2024-03-07T05:59:57Z
# firru set-source policies/r1-synthesized/k8s-worker04_beg_05_berylia_org.yml allow-tcp-METALLB-MEMBERLIST k8s-control-plane k8s-worker01 k8s-worker02 k8s-worker03  # widened REVIEW: ANY_V4 -> [k8s-control-plane, k8s-worker01, k8s-worker02, k8s-worker03]
firru set-source policies/r1-synthesized/k8s-worker04_beg_05_berylia_org.yml allow-tcp-NODE-EXPORTER k8s-worker02_beg_05_berylia_org  # narrowed observed: ANY -> [k8s-worker02_beg_05_berylia_org]
firru set-source policies/r1-synthesized/k8s-worker04_beg_05_berylia_org.yml allow-tcp-K8S-KUBELET k8s-worker02_beg_05_berylia_org  # narrowed observed: ANY -> [k8s-worker02_beg_05_berylia_org]
# firru set-source policies/r1-synthesized/k8s-worker04_beg_05_berylia_org.yml allow-udp-METALLB-MEMBERLIST k8s-control-plane k8s-worker01 k8s-worker02 k8s-worker03  # widened REVIEW: ANY_V4 -> [k8s-control-plane, k8s-worker01, k8s-worker02, k8s-worker03]
firru set-action policies/r1-synthesized/k8s-worker04_beg_05_berylia_org.yml allow-tcp-BGP deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/k8s-worker04_beg_05_berylia_org.yml allow-tcp-METALLB-METRICS deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/k8s-worker04_beg_05_berylia_org.yml allow-tcp-K8S-KUBE-PROXY deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/k8s-worker04_beg_05_berylia_org.yml allow-egress-tcp-BGP --from policies/r2-tightened/k8s-worker04_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker04_beg_05_berylia_org.yml allow-egress-tcp-DOCKER-SWARM --from policies/r2-tightened/k8s-worker04_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker04_beg_05_berylia_org.yml allow-egress-tcp-K8S-API-SERVER --from policies/r2-tightened/k8s-worker04_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker04_beg_05_berylia_org.yml allow-egress-tcp-K8S-NODEPORT --from policies/r2-tightened/k8s-worker04_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker04_beg_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/k8s-worker04_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker04_beg_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/k8s-worker04_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker04_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/k8s-worker04_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/k8s-worker04_beg_05_berylia_org.yml allow-egress-udp-DOCKER-SWARM --from policies/r2-tightened/k8s-worker04_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# keycloak: policies/r1-synthesized/keycloak_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/keycloak_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:08Z to 2024-03-07T05:59:59Z
# firru set-source policies/r1-synthesized/keycloak_bgp_05_berylia_org.yml allow-tcp-HTTPS BGP_5_GT  # pinned, narrowed: ANY -> [BGP_5_GT]; the site scores tcp/443 (assumed: green-team activity, 6003 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/keycloak_bgp_05_berylia_org.yml allow-tcp-TCP_22395 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/keycloak_bgp_05_berylia_org.yml allow-udp-KEYCLOAK-PING deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/keycloak_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/keycloak_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/keycloak_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/keycloak_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/keycloak_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/keycloak_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# lemonldapng: policies/r1-synthesized/lemonldapng_int_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/lemonldapng_int_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:01Z to 2024-03-07T05:59:49Z
# firru set-source policies/r1-synthesized/lemonldapng_int_beg_05_berylia_org.yml allow-tcp-HTTP BEG_INT_12_GT  # pinned, narrowed: ANY -> [BEG_INT_12_GT]; the site scores tcp/80 (assumed: green-team activity, 6103 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/lemonldapng_int_beg_05_berylia_org.yml allow-tcp-HTTPS BEG_INT_12_GT  # pinned, narrowed: ANY -> [BEG_INT_12_GT]; the site scores tcp/443 (assumed: green-team activity, 6070 answered flows in 22 of 22 hours of d1+night)
# firru add-term policies/r1-synthesized/lemonldapng_int_beg_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/lemonldapng_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/lemonldapng_int_beg_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/lemonldapng_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/lemonldapng_int_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/lemonldapng_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# lims: policies/r1-synthesized/lims_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/lims_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:55Z
# firru set-source policies/r1-synthesized/lims_bgp_05_berylia_org.yml allow-tcp-HTTP BGP_5_GT  # pinned, narrowed: ANY -> [BGP_5_GT]; the site scores tcp/80 (assumed: green-team activity, 6000 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/lims_bgp_05_berylia_org.yml allow-tcp-HTTPS BGP_5_GT  # pinned, narrowed: ANY -> [BGP_5_GT]; the site scores tcp/443 (assumed: green-team activity, 6001 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/lims_bgp_05_berylia_org.yml allow-tcp-HTTP-ALT deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/lims_bgp_05_berylia_org.yml allow-tcp-TCP_8888 deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/lims_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/lims_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/lims_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/lims_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/lims_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/lims_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# mail: policies/r1-synthesized/mail_int_baf_05_berylia_org.yml
#   proposal: policies/r2-tightened/mail_int_baf_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:01Z to 2024-03-07T05:59:59Z
# firru set-source policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-SMTP BAF_INT_GT  # pinned, narrowed: ANY -> [BAF_INT_GT]; the site scores tcp/25 (assumed: green-team activity, 3888 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-HTTP BAF_INT_GT  # pinned, narrowed: ANY -> [BAF_INT_GT]; the site scores tcp/80 (assumed: green-team activity, 2991 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-HTTPS BAF_INT_GT  # pinned, narrowed: ANY -> [BAF_INT_GT]; the site scores tcp/443 (assumed: green-team activity, 2991 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-WINDOWS-SMB BAF_INT_GT  # pinned, narrowed: ANY -> [BAF_INT_GT]; the site scores tcp/445 (assumed: green-team activity, 1494 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-SMTPS BAF_INT_GT  # pinned, narrowed: ANY -> [BAF_INT_GT]; the site scores tcp/465 (assumed: green-team activity, 2990 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-SMTP-SUBMIT BAF_INT_GT  # pinned, narrowed: ANY -> [BAF_INT_GT]; the site scores tcp/587 (assumed: green-team activity, 2993 answered flows in 22 of 22 hours of d1+night)
firru set-source policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-WINDOWS-RPC-DYNAMIC dc1_int_baf_05_berylia_org dc2_int_baf_05_berylia_org  # narrowed observed: ANY -> [dc1_int_baf_05_berylia_org, dc2_int_baf_05_berylia_org]
firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-TCP_81 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-WINDOWS-RPC-ENDPOINT-MAPPER deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-NETBIOS-SSN-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BAF_INT_HOSTS
firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-TCP_444 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-MSEXCHANGEDELIVERY deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-WINDOWS-RPC-HTTPS deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-MSEXCHANGEFRONTENDTRANSPORT deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-SMSVCHOST deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-MSEXCHANGEADTOPOLOGY deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-EDGETRANSPORT deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-TCP_3800 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-HOSTCONTROLLERSERVICE deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-NODERUNNER deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-tcp-MSEXCHANGERPC deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-udp-NETBIOS-NS-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BAF_INT_HOSTS
# firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-udp-NETBIOS-DGM-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BAF_INT_HOSTS
# firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-udp-RDP deny --log  # pinned, denied: no flows in the window; the site declares BAF_INT_GT, BAF_INT_MGMT, MGMT_HOSTS
# firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
# firru set-action policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-udp-LLMNR deny --log  # pinned, denied: no flows in the window; the site declares LLMNR_SOURCES_V4, LLMNR_SOURCES_V6
# firru add-term policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-egress-tcp-DNS-TCP --from policies/r2-tightened/mail_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-egress-tcp-KERBEROS-TCP --from policies/r2-tightened/mail_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-egress-tcp-LDAP-GC --from policies/r2-tightened/mail_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-egress-tcp-LDAP-TCP --from policies/r2-tightened/mail_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/mail_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/mail_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/mail_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-ENDPOINT-MAPPER --from policies/r2-tightened/mail_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-egress-tcp-WINDOWS-SMB --from policies/r2-tightened/mail_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/mail_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-egress-udp-LDAP-UDP --from policies/r2-tightened/mail_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-egress-udp-NETBIOS-DGM-LEGACY --from policies/r2-tightened/mail_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-egress-udp-NETBIOS-NS-LEGACY --from policies/r2-tightened/mail_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/mail_int_baf_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/mail_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# maintenance: policies/r1-synthesized/maintenance_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/maintenance_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:03Z to 2024-03-07T05:59:58Z
# firru set-source policies/r1-synthesized/maintenance_beg_05_berylia_org.yml allow-tcp-HTTP BEG_5_GT  # pinned, narrowed: ANY -> [BEG_5_GT]; the site scores tcp/80 (assumed: green-team activity, 6084 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/maintenance_beg_05_berylia_org.yml allow-tcp-HTTPS BEG_5_GT  # pinned, narrowed: ANY -> [BEG_5_GT]; the site scores tcp/443 (assumed: green-team activity, 6068 answered flows in 22 of 22 hours of d1+night)
# firru add-term policies/r1-synthesized/maintenance_beg_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/maintenance_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/maintenance_beg_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/maintenance_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/maintenance_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/maintenance_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/maintenance_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/maintenance_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# mcs: policies/r1-synthesized/mcs_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/mcs_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:59Z
# firru add-source policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-tcp-SSH BGP_INT_GT  # widened REVIEW: [BGP_20_GT, BGP_20_MGMT, MGMT_HOSTS] -> [BGP_20_GT, BGP_INT_GT, BGP_20_MGMT, MGMT_HOSTS]
# firru set-source policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-tcp-HTTPS BGP_20_GT BGP_5_GT BGP_INT_GT  # pinned, narrowed: ANY -> [BGP_20_GT, BGP_5_GT, BGP_INT_GT]; the site scores tcp/443 (assumed: green-team activity, 9006 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-tcp-HTTP deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-tcp-DOCKER-SWARM deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-tcp-TCP_5050 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-tcp-POSTGRES deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-tcp-REDIS deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-tcp-TCP_8000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-tcp-TCP_8086 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-tcp-TCP_8161 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-tcp-TCP_9000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-tcp-DNP3 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-tcp-TCP_20260 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-tcp-TCP_20310 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-tcp-WINDOWS-RPC-DYNAMIC deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-udp-VXLAN deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-udp-DOCKER-SWARM deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/mcs_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/mcs_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/mcs_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/mcs_bgp_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/mcs_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# news: policies/r1-synthesized/news_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/news_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:02Z to 2024-03-07T05:59:59Z
# firru set-source policies/r1-synthesized/news_beg_05_berylia_org.yml allow-tcp-HTTP BEG_5_GT  # pinned, narrowed: ANY -> [BEG_5_GT]; the site scores tcp/80 (assumed: green-team activity, 6071 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/news_beg_05_berylia_org.yml allow-tcp-HTTPS BEG_5_GT  # pinned, narrowed: ANY -> [BEG_5_GT]; the site scores tcp/443 (assumed: green-team activity, 6069 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/news_beg_05_berylia_org.yml allow-tcp-MYSQL deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/news_beg_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/news_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/news_beg_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/news_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/news_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/news_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# nextcloud: policies/r1-synthesized/nextcloud_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/nextcloud_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:01Z to 2024-03-07T05:59:59Z
# firru set-source policies/r1-synthesized/nextcloud_bgp_05_berylia_org.yml allow-tcp-HTTP BGP_5_GT  # pinned, narrowed: ANY -> [BGP_5_GT]; the site scores tcp/80 (assumed: green-team activity, 6002 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/nextcloud_bgp_05_berylia_org.yml allow-tcp-HTTPS BGP_5_GT  # pinned, narrowed: ANY -> [BGP_5_GT]; the site scores tcp/443 (assumed: green-team activity, 6004 answered flows in 22 of 22 hours of d1+night)
# firru add-term policies/r1-synthesized/nextcloud_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/nextcloud_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/nextcloud_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/nextcloud_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/nextcloud_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/nextcloud_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# ns1: policies/r1-synthesized/ns1_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/ns1_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:04Z to 2024-03-07T05:59:59Z
firru set-action policies/r1-synthesized/ns1_bgp_05_berylia_org.yml allow-tcp-DNS-TCP deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/ns1_bgp_05_berylia_org.yml allow-tcp-TCP_5353 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/ns1_bgp_05_berylia_org.yml allow-udp-DNS-UDP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/ns1_bgp_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
# firru add-term policies/r1-synthesized/ns1_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/ns1_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ns1_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/ns1_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ns1_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/ns1_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# ns2: policies/r1-synthesized/ns2_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/ns2_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:58Z
firru set-action policies/r1-synthesized/ns2_bgp_05_berylia_org.yml allow-tcp-DNS-TCP deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/ns2_bgp_05_berylia_org.yml allow-tcp-TCP_5353 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/ns2_bgp_05_berylia_org.yml allow-udp-DNS-UDP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/ns2_bgp_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
# firru add-term policies/r1-synthesized/ns2_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/ns2_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ns2_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/ns2_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ns2_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/ns2_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# owncloud: policies/r1-synthesized/owncloud_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/owncloud_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:02Z to 2024-03-07T05:59:57Z
# firru add-source policies/r1-synthesized/owncloud_beg_05_berylia_org.yml allow-tcp-SSH BEG_INT_12_GT  # widened REVIEW: [BEG_5_GT, MGMT_HOSTS] -> [BEG_5_GT, BEG_INT_12_GT, MGMT_HOSTS]
# firru set-source policies/r1-synthesized/owncloud_beg_05_berylia_org.yml allow-tcp-HTTP BEG_5_GT  # pinned, narrowed: ANY -> [BEG_5_GT]; the site scores tcp/80 (assumed: green-team activity, 6068 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/owncloud_beg_05_berylia_org.yml allow-tcp-HTTPS BEG_5_GT  # pinned, narrowed: ANY -> [BEG_5_GT]; the site scores tcp/443 (assumed: green-team activity, 6073 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/owncloud_beg_05_berylia_org.yml allow-tcp-WINDOWS-SMB BEG_INT_12_GT  # pinned, narrowed: ANY -> [BEG_INT_12_GT]; the site scores tcp/445 (assumed: green-team activity, 844 answered flows in 7 of 22 hours of d1+night)
# firru set-action policies/r1-synthesized/owncloud_beg_05_berylia_org.yml allow-tcp-NETBIOS-SSN-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BEG_5_HOSTS
firru set-action policies/r1-synthesized/owncloud_beg_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/owncloud_beg_05_berylia_org.yml allow-udp-NETBIOS-NS-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BEG_5_HOSTS
# firru set-action policies/r1-synthesized/owncloud_beg_05_berylia_org.yml allow-udp-NETBIOS-DGM-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BEG_5_HOSTS
# firru add-term policies/r1-synthesized/owncloud_beg_05_berylia_org.yml allow-egress-tcp-DNS-TCP --from policies/r2-tightened/owncloud_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/owncloud_beg_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/owncloud_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/owncloud_beg_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/owncloud_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/owncloud_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/owncloud_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/owncloud_beg_05_berylia_org.yml allow-egress-udp-NETBIOS-DGM-LEGACY --from policies/r2-tightened/owncloud_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/owncloud_beg_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/owncloud_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# salt-master: policies/r1-synthesized/salt-master_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/salt-master_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:01Z to 2024-03-07T05:59:59Z
# firru set-source policies/r1-synthesized/salt-master_beg_05_berylia_org.yml allow-tcp-HTTP BEG_INT_12_GT  # pinned, widened: ANY_V4 -> [BEG_INT_12_GT]; the site scores tcp/80 (assumed: green-team activity, 1881 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/salt-master_beg_05_berylia_org.yml allow-tcp-HTTPS BEG_INT_12_GT  # pinned, widened: ANY_V4 -> [BEG_INT_12_GT]; the site scores tcp/443 (assumed: green-team activity, 1879 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/salt-master_beg_05_berylia_org.yml allow-tcp-TCP_4505 gas-maintenance-terminal_beg_05_berylia_org  # pinned, widened: ANY_V4 -> [gas-maintenance-terminal_beg_05_berylia_org]; the site scores tcp/4505 (assumed: green-team activity, 1104 answered flows in 9 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/salt-master_beg_05_berylia_org.yml allow-tcp-TCP_4506 BEG_17_HOSTS  # pinned, widened: ANY_V4 -> [BEG_17_HOSTS]; the site scores tcp/4506 (assumed: green-team activity, 1106 answered flows in 9 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/salt-master_beg_05_berylia_org.yml allow-tcp-TCP_3333 deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/salt-master_beg_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/salt-master_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/salt-master_beg_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/salt-master_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/salt-master_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/salt-master_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/salt-master_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/salt-master_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# siem-server: policies/r1-synthesized/siem-server.yml
#   proposal: policies/r2-tightened/siem-server.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:59Z
# firru set-action policies/r1-synthesized/siem-server.yml allow-tcp-SSH deny --log  # pinned, denied: no flows in the window; the site declares MGMT_HOSTS
firru set-action policies/r1-synthesized/siem-server.yml allow-tcp-SYSLOG deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/siem-server.yml allow-udp-SYSLOG deny --log  # denied unexercised: no flows in the window

# ticketdesk: policies/r1-synthesized/ticketdesk_int_baf_05_berylia_org.yml
#   proposal: policies/r2-tightened/ticketdesk_int_baf_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:01Z to 2024-03-07T05:59:54Z
# firru set-source policies/r1-synthesized/ticketdesk_int_baf_05_berylia_org.yml allow-tcp-HTTP BAF_INT_GT  # pinned, narrowed: ANY -> [BAF_INT_GT]; the site scores tcp/80 (assumed: green-team activity, 6014 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/ticketdesk_int_baf_05_berylia_org.yml allow-tcp-HTTPS BAF_INT_GT  # pinned, narrowed: ANY -> [BAF_INT_GT]; the site scores tcp/443 (assumed: green-team activity, 5997 answered flows in 22 of 22 hours of d1+night)
# firru add-term policies/r1-synthesized/ticketdesk_int_baf_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/ticketdesk_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ticketdesk_int_baf_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/ticketdesk_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ticketdesk_int_baf_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/ticketdesk_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# visitor: policies/r1-synthesized/visitor_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/visitor_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:01Z to 2024-03-07T05:59:55Z
# firru set-source policies/r1-synthesized/visitor_bgp_05_berylia_org.yml allow-tcp-HTTP BGP_5_GT  # pinned, narrowed: ANY -> [BGP_5_GT]; the site scores tcp/80 (assumed: green-team activity, 6026 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/visitor_bgp_05_berylia_org.yml allow-tcp-HTTPS BGP_5_GT  # pinned, narrowed: ANY -> [BGP_5_GT]; the site scores tcp/443 (assumed: green-team activity, 5999 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/visitor_bgp_05_berylia_org.yml allow-tcp-TCP_5000 deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/visitor_bgp_05_berylia_org.yml allow-egress-tcp-DNS-TCP --from policies/r2-tightened/visitor_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/visitor_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/visitor_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/visitor_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/visitor_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/visitor_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/visitor_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# whistleblowhub: policies/r1-synthesized/whistleblowhub_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/whistleblowhub_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:09Z to 2024-03-07T05:59:50Z
# firru set-source policies/r1-synthesized/whistleblowhub_bgp_05_berylia_org.yml allow-tcp-HTTP BGP_5_GT  # pinned, narrowed: ANY -> [BGP_5_GT]; the site scores tcp/80 (assumed: green-team activity, 6033 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/whistleblowhub_bgp_05_berylia_org.yml allow-tcp-HTTPS BGP_5_GT  # pinned, narrowed: ANY -> [BGP_5_GT]; the site scores tcp/443 (assumed: green-team activity, 6000 answered flows in 22 of 22 hours of d1+night)
# firru add-term policies/r1-synthesized/whistleblowhub_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/whistleblowhub_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/whistleblowhub_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/whistleblowhub_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/whistleblowhub_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/whistleblowhub_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# ws1-baf01: policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml
#   proposal: policies/r2-tightened/ws1-baf01_int_baf_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:59Z
# firru set-source policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-tcp-WINDOWS-SMB BAF_INT_GT  # pinned, narrowed: ANY -> [BAF_INT_GT]; the site scores tcp/445 (assumed: green-team activity, 1494 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-tcp-WINDOWS-RPC-ENDPOINT-MAPPER deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-tcp-NETBIOS-SSN-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BAF_INT_HOSTS
# firru set-action policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-tcp-WINDOWS-CDP deny --log  # pinned, denied: no flows in the window; the site declares BAF_INT_HOSTS
firru set-action policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-tcp-WINDOWS-WINRM-UNCONFIGURED deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-udp-NETBIOS-NS-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BAF_INT_HOSTS
# firru set-action policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-udp-NETBIOS-DGM-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BAF_INT_HOSTS
# firru set-action policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-udp-RDP deny --log  # pinned, denied: no flows in the window; the site declares BAF_INT_GT, BAF_INT_MGMT, MGMT_HOSTS
# firru set-action policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-udp-WINDOWS-CDP deny --log  # pinned, denied: no flows in the window; the site declares BAF_INT_HOSTS
# firru set-action policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
# firru set-action policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-udp-LLMNR deny --log  # pinned, denied: no flows in the window; the site declares LLMNR_SOURCES_V4, LLMNR_SOURCES_V6
# firru add-term policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-egress-tcp-DNS-TCP --from policies/r2-tightened/ws1-baf01_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-egress-tcp-HTTPS --from policies/r2-tightened/ws1-baf01_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-egress-tcp-KERBEROS-TCP --from policies/r2-tightened/ws1-baf01_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-egress-tcp-LDAP-TCP --from policies/r2-tightened/ws1-baf01_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/ws1-baf01_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/ws1-baf01_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/ws1-baf01_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-ENDPOINT-MAPPER --from policies/r2-tightened/ws1-baf01_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-egress-tcp-WINDOWS-SMB --from policies/r2-tightened/ws1-baf01_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/ws1-baf01_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-egress-udp-LDAP-UDP --from policies/r2-tightened/ws1-baf01_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-egress-udp-NETBIOS-DGM-LEGACY --from policies/r2-tightened/ws1-baf01_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-egress-udp-NETBIOS-NS-LEGACY --from policies/r2-tightened/ws1-baf01_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-baf01_int_baf_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/ws1-baf01_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# ws1-beg01: policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/ws1-beg01_int_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:56Z
# firru set-source policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-SMB BEG_INT_12_GT  # pinned, narrowed: ANY -> [BEG_INT_12_GT]; the site scores tcp/445 (assumed: green-team activity, 1999 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-RPC-ENDPOINT-MAPPER deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-tcp-NETBIOS-SSN-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
# firru set-action policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-CDP deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
firru set-action policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-WINRM-UNCONFIGURED deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-udp-NETBIOS-NS-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
# firru set-action policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-udp-NETBIOS-DGM-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
# firru set-action policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-udp-RDP deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_GT, BEG_INT_12_MGMT, MGMT_HOSTS
# firru set-action policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-udp-WINDOWS-CDP deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
# firru set-action policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
# firru set-action policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-udp-LLMNR deny --log  # pinned, denied: no flows in the window; the site declares LLMNR_SOURCES_V4, LLMNR_SOURCES_V6
# firru add-term policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-egress-tcp-DNS-TCP --from policies/r2-tightened/ws1-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-egress-tcp-HTTP --from policies/r2-tightened/ws1-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-egress-tcp-KERBEROS-TCP --from policies/r2-tightened/ws1-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-egress-tcp-LDAP-TCP --from policies/r2-tightened/ws1-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/ws1-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-ENDPOINT-MAPPER --from policies/r2-tightened/ws1-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-SMB --from policies/r2-tightened/ws1-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/ws1-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-egress-udp-LDAP-UDP --from policies/r2-tightened/ws1-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-egress-udp-NETBIOS-DGM-LEGACY --from policies/r2-tightened/ws1-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-egress-udp-NETBIOS-NS-LEGACY --from policies/r2-tightened/ws1-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg01_int_beg_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/ws1-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# ws1-beg02: policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/ws1-beg02_int_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:01Z to 2024-03-07T05:59:59Z
# firru set-source policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-SMB BEG_INT_12_GT  # pinned, narrowed: ANY -> [BEG_INT_12_GT]; the site scores tcp/445 (assumed: green-team activity, 1999 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-RPC-ENDPOINT-MAPPER deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-tcp-NETBIOS-SSN-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
# firru set-action policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-CDP deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
firru set-action policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-WINRM-UNCONFIGURED deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-udp-NETBIOS-NS-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
# firru set-action policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-udp-NETBIOS-DGM-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
# firru set-action policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-udp-RDP deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_GT, BEG_INT_12_MGMT, MGMT_HOSTS
# firru set-action policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-udp-WINDOWS-CDP deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
# firru set-action policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
# firru set-action policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-udp-LLMNR deny --log  # pinned, denied: no flows in the window; the site declares LLMNR_SOURCES_V4, LLMNR_SOURCES_V6
# firru add-term policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-egress-tcp-DNS-TCP --from policies/r2-tightened/ws1-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-egress-tcp-HTTP --from policies/r2-tightened/ws1-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-egress-tcp-HTTPS --from policies/r2-tightened/ws1-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-egress-tcp-KERBEROS-TCP --from policies/r2-tightened/ws1-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-egress-tcp-LDAP-TCP --from policies/r2-tightened/ws1-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/ws1-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-ENDPOINT-MAPPER --from policies/r2-tightened/ws1-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-SMB --from policies/r2-tightened/ws1-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/ws1-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-egress-udp-LDAP-UDP --from policies/r2-tightened/ws1-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-egress-udp-NETBIOS-DGM-LEGACY --from policies/r2-tightened/ws1-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-egress-udp-NETBIOS-NS-LEGACY --from policies/r2-tightened/ws1-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws1-beg02_int_beg_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/ws1-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# ws2-beg01: policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/ws2-beg01_int_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:02Z to 2024-03-07T05:59:59Z
# firru set-source policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-SMB BEG_INT_12_GT  # pinned, narrowed: ANY -> [BEG_INT_12_GT]; the site scores tcp/445 (assumed: green-team activity, 2000 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-RPC-ENDPOINT-MAPPER deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-tcp-NETBIOS-SSN-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
# firru set-action policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-CDP deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
firru set-action policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-WINRM-UNCONFIGURED deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-udp-NETBIOS-NS-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
# firru set-action policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-udp-NETBIOS-DGM-LEGACY deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
# firru set-action policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-udp-RDP deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_GT, BEG_INT_12_MGMT, MGMT_HOSTS
# firru set-action policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-udp-WINDOWS-CDP deny --log  # pinned, denied: no flows in the window; the site declares BEG_INT_12_HOSTS
# firru set-action policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
# firru set-action policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-udp-LLMNR deny --log  # pinned, denied: no flows in the window; the site declares LLMNR_SOURCES_V4, LLMNR_SOURCES_V6
# firru add-term policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-egress-tcp-DNS-TCP --from policies/r2-tightened/ws2-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-egress-tcp-HTTP --from policies/r2-tightened/ws2-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-egress-tcp-HTTPS --from policies/r2-tightened/ws2-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-egress-tcp-KERBEROS-TCP --from policies/r2-tightened/ws2-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-egress-tcp-LDAP-TCP --from policies/r2-tightened/ws2-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/ws2-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-ENDPOINT-MAPPER --from policies/r2-tightened/ws2-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-SMB --from policies/r2-tightened/ws2-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/ws2-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-egress-udp-LDAP-UDP --from policies/r2-tightened/ws2-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-egress-udp-NETBIOS-DGM-LEGACY --from policies/r2-tightened/ws2-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg01_int_beg_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/ws2-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# ws2-beg02: policies/r1-synthesized/ws2-beg02_int_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/ws2-beg02_int_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:56Z
firru set-action policies/r1-synthesized/ws2-beg02_int_beg_05_berylia_org.yml allow-tcp-WINDOWS-WINRM-UNCONFIGURED deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/ws2-beg02_int_beg_05_berylia_org.yml allow-egress-tcp-DNS-TCP --from policies/r2-tightened/ws2-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg02_int_beg_05_berylia_org.yml allow-egress-tcp-HTTP --from policies/r2-tightened/ws2-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg02_int_beg_05_berylia_org.yml allow-egress-tcp-KERBEROS-TCP --from policies/r2-tightened/ws2-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg02_int_beg_05_berylia_org.yml allow-egress-tcp-LDAP-TCP --from policies/r2-tightened/ws2-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg02_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/ws2-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg02_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-ENDPOINT-MAPPER --from policies/r2-tightened/ws2-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg02_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-SMB --from policies/r2-tightened/ws2-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg02_int_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/ws2-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg02_int_beg_05_berylia_org.yml allow-egress-udp-LDAP-UDP --from policies/r2-tightened/ws2-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg02_int_beg_05_berylia_org.yml allow-egress-udp-NETBIOS-DGM-LEGACY --from policies/r2-tightened/ws2-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg02_int_beg_05_berylia_org.yml allow-egress-udp-NETBIOS-NS-LEGACY --from policies/r2-tightened/ws2-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws2-beg02_int_beg_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/ws2-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# ws3-baf05: policies/r1-synthesized/ws3-baf05_int_baf_05_berylia_org.yml
#   proposal: policies/r2-tightened/ws3-baf05_int_baf_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:57Z
firru set-action policies/r1-synthesized/ws3-baf05_int_baf_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/ws3-baf05_int_baf_05_berylia_org.yml allow-udp-IPP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/ws3-baf05_int_baf_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
# firru add-term policies/r1-synthesized/ws3-baf05_int_baf_05_berylia_org.yml allow-egress-tcp-DNS-TCP --from policies/r2-tightened/ws3-baf05_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-baf05_int_baf_05_berylia_org.yml allow-egress-tcp-KERBEROS-TCP --from policies/r2-tightened/ws3-baf05_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-baf05_int_baf_05_berylia_org.yml allow-egress-tcp-LDAP-GC --from policies/r2-tightened/ws3-baf05_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-baf05_int_baf_05_berylia_org.yml allow-egress-tcp-LDAP-TCP --from policies/r2-tightened/ws3-baf05_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-baf05_int_baf_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/ws3-baf05_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-baf05_int_baf_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/ws3-baf05_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-baf05_int_baf_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/ws3-baf05_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-baf05_int_baf_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/ws3-baf05_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-baf05_int_baf_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/ws3-baf05_int_baf_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# ws3-beg01: policies/r1-synthesized/ws3-beg01_int_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/ws3-beg01_int_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:52Z
firru set-action policies/r1-synthesized/ws3-beg01_int_beg_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/ws3-beg01_int_beg_05_berylia_org.yml allow-udp-IPP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/ws3-beg01_int_beg_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
# firru add-term policies/r1-synthesized/ws3-beg01_int_beg_05_berylia_org.yml allow-egress-tcp-KERBEROS-TCP --from policies/r2-tightened/ws3-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg01_int_beg_05_berylia_org.yml allow-egress-tcp-LDAP-GC --from policies/r2-tightened/ws3-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg01_int_beg_05_berylia_org.yml allow-egress-tcp-LDAP-TCP --from policies/r2-tightened/ws3-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg01_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/ws3-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg01_int_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/ws3-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg01_int_beg_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/ws3-beg01_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# ws3-beg02: policies/r1-synthesized/ws3-beg02_int_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/ws3-beg02_int_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:03Z to 2024-03-07T05:59:52Z
firru set-action policies/r1-synthesized/ws3-beg02_int_beg_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/ws3-beg02_int_beg_05_berylia_org.yml allow-udp-IPP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/ws3-beg02_int_beg_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
# firru add-term policies/r1-synthesized/ws3-beg02_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/ws3-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg02_int_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/ws3-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg02_int_beg_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/ws3-beg02_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# ws3-beg03: policies/r1-synthesized/ws3-beg03_int_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/ws3-beg03_int_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:55Z
firru set-action policies/r1-synthesized/ws3-beg03_int_beg_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/ws3-beg03_int_beg_05_berylia_org.yml allow-udp-IPP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/ws3-beg03_int_beg_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
# firru add-term policies/r1-synthesized/ws3-beg03_int_beg_05_berylia_org.yml allow-egress-tcp-DNS-TCP --from policies/r2-tightened/ws3-beg03_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg03_int_beg_05_berylia_org.yml allow-egress-tcp-HTTPS --from policies/r2-tightened/ws3-beg03_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg03_int_beg_05_berylia_org.yml allow-egress-tcp-KERBEROS-TCP --from policies/r2-tightened/ws3-beg03_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg03_int_beg_05_berylia_org.yml allow-egress-tcp-LDAP-GC --from policies/r2-tightened/ws3-beg03_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg03_int_beg_05_berylia_org.yml allow-egress-tcp-LDAP-TCP --from policies/r2-tightened/ws3-beg03_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg03_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/ws3-beg03_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg03_int_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/ws3-beg03_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg03_int_beg_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/ws3-beg03_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# ws3-beg04: policies/r1-synthesized/ws3-beg04_int_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/ws3-beg04_int_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:59Z
firru set-action policies/r1-synthesized/ws3-beg04_int_beg_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/ws3-beg04_int_beg_05_berylia_org.yml allow-udp-IPP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/ws3-beg04_int_beg_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
# firru add-term policies/r1-synthesized/ws3-beg04_int_beg_05_berylia_org.yml allow-egress-tcp-DNS-TCP --from policies/r2-tightened/ws3-beg04_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg04_int_beg_05_berylia_org.yml allow-egress-tcp-KERBEROS-TCP --from policies/r2-tightened/ws3-beg04_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg04_int_beg_05_berylia_org.yml allow-egress-tcp-LDAP-GC --from policies/r2-tightened/ws3-beg04_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg04_int_beg_05_berylia_org.yml allow-egress-tcp-LDAP-TCP --from policies/r2-tightened/ws3-beg04_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg04_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/ws3-beg04_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg04_int_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/ws3-beg04_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg04_int_beg_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/ws3-beg04_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# ws3-beg05: policies/r1-synthesized/ws3-beg05_int_beg_05_berylia_org.yml
#   proposal: policies/r2-tightened/ws3-beg05_int_beg_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:55Z
firru set-action policies/r1-synthesized/ws3-beg05_int_beg_05_berylia_org.yml allow-udp-NTP deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/ws3-beg05_int_beg_05_berylia_org.yml allow-udp-IPP deny --log  # denied unexercised: no flows in the window
# firru set-action policies/r1-synthesized/ws3-beg05_int_beg_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
# firru add-term policies/r1-synthesized/ws3-beg05_int_beg_05_berylia_org.yml allow-egress-tcp-DNS-TCP --from policies/r2-tightened/ws3-beg05_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg05_int_beg_05_berylia_org.yml allow-egress-tcp-KERBEROS-TCP --from policies/r2-tightened/ws3-beg05_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg05_int_beg_05_berylia_org.yml allow-egress-tcp-LDAP-GC --from policies/r2-tightened/ws3-beg05_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg05_int_beg_05_berylia_org.yml allow-egress-tcp-LDAP-TCP --from policies/r2-tightened/ws3-beg05_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg05_int_beg_05_berylia_org.yml allow-egress-tcp-WINDOWS-RPC-DYNAMIC --from policies/r2-tightened/ws3-beg05_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg05_int_beg_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/ws3-beg05_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws3-beg05_int_beg_05_berylia_org.yml allow-egress-udp-NTP --from policies/r2-tightened/ws3-beg05_int_beg_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# ws5-m365: policies/r1-synthesized/ws5-m365.yml
#   proposal: policies/r2-tightened/ws5-m365.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], none for this host
#   no edits proposed

# ws6-m365: policies/r1-synthesized/ws6-m365_int_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/ws6-m365_int_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:01Z to 2024-03-07T05:59:57Z
# firru set-action policies/r1-synthesized/ws6-m365_int_bgp_05_berylia_org.yml allow-tcp-RDP deny --log  # pinned, denied: no flows in the window; the site declares BGP_INT_GT, BGP_INT_MGMT, MGMT_HOSTS
# firru set-action policies/r1-synthesized/ws6-m365_int_bgp_05_berylia_org.yml allow-udp-MDNS deny --log  # pinned, denied: no flows in the window; the site declares MDNS_SOURCES_V4, MDNS_SOURCES_V6
# firru add-term policies/r1-synthesized/ws6-m365_int_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/ws6-m365_int_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws6-m365_int_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/ws6-m365_int_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/ws6-m365_int_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/ws6-m365_int_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# www: policies/r1-synthesized/www_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/www_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:59Z
# firru set-source policies/r1-synthesized/www_bgp_05_berylia_org.yml allow-tcp-HTTP BGP_5_GT  # pinned, narrowed: ANY -> [BGP_5_GT]; the site scores tcp/80 (assumed: green-team activity, 6006 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/www_bgp_05_berylia_org.yml allow-tcp-HTTPS BGP_5_GT  # pinned, narrowed: ANY -> [BGP_5_GT]; the site scores tcp/443 (assumed: green-team activity, 6003 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/www_bgp_05_berylia_org.yml allow-tcp-FTP-CONTROL deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/www_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/www_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/www_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/www_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/www_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/www_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)

# xroad-securityserver: policies/r1-synthesized/xroad-securityserver_bgp_05_berylia_org.yml
#   proposal: policies/r2-tightened/xroad-securityserver_bgp_05_berylia_org.yml
#   Flows: data/flows [--window night: 2024-03-06 17:00Z to 2024-03-07 06:00Z], 2024-03-06T17:00:00Z to 2024-03-07T05:59:58Z
# firru set-source policies/r1-synthesized/xroad-securityserver_bgp_05_berylia_org.yml allow-tcp-HTTPS BGP_5_GT  # pinned, narrowed: ANY -> [BGP_5_GT]; the site scores tcp/443 (assumed: green-team activity, 3001 answered flows in 22 of 22 hours of d1+night)
# firru set-source policies/r1-synthesized/xroad-securityserver_bgp_05_berylia_org.yml allow-tcp-TCP_5588 BGP_5_GT  # pinned, narrowed: ANY -> [BGP_5_GT]; the site scores tcp/5588 (assumed: green-team activity, 3020 answered flows in 22 of 22 hours of d1+night)
firru set-action policies/r1-synthesized/xroad-securityserver_bgp_05_berylia_org.yml allow-tcp-HTTP deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/xroad-securityserver_bgp_05_berylia_org.yml allow-tcp-TCP_4000 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/xroad-securityserver_bgp_05_berylia_org.yml allow-tcp-TCP_5500 deny --log  # denied unexercised: no flows in the window
firru set-action policies/r1-synthesized/xroad-securityserver_bgp_05_berylia_org.yml allow-tcp-TCP_5577 deny --log  # denied unexercised: no flows in the window
# firru add-term policies/r1-synthesized/xroad-securityserver_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1514 --from policies/r2-tightened/xroad-securityserver_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/xroad-securityserver_bgp_05_berylia_org.yml allow-egress-tcp-TCP_1515 --from policies/r2-tightened/xroad-securityserver_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
# firru add-term policies/r1-synthesized/xroad-securityserver_bgp_05_berylia_org.yml allow-egress-udp-DNS-UDP --from policies/r2-tightened/xroad-securityserver_bgp_05_berylia_org.yml --direction out --defs def/  # egress proposed (added)
