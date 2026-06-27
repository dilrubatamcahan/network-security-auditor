"""
Mock Cisco IOS device — returns a realistic but deliberately vulnerable
running-config so the auditor can be demonstrated without real hardware.

Usage:
  from mock_device import get_mock_config
  config = get_mock_config()   # returns str
"""

MOCK_RUNNING_CONFIG = """\
!
version 15.4
service timestamps debug datetime msec
! NOTE: service password-encryption is NOT set (vulnerability)
!
hostname CORE-SW-01
!
! No enable secret — only enable password (vulnerability)
enable password Cisco123
!
! No login banner (vulnerability)
!
ip ssh version 2
ip ssh time-out 60
ip ssh authentication-retries 3
!
! No ip source-route disable (vulnerability)
!
interface GigabitEthernet0/0
 description WAN-UPLINK
 ip address 192.168.1.1 255.255.255.0
 duplex auto
 speed auto
!
interface GigabitEthernet0/1
 ip address 10.0.0.1 255.255.255.0
!
interface GigabitEthernet0/2
 ! No description, no shutdown, no IP — unused (vulnerability)
!
interface GigabitEthernet0/3
 ! No description, no shutdown, no IP — unused (vulnerability)
!
interface Loopback0
 ip address 1.1.1.1 255.255.255.255
!
! SNMP with default community string (vulnerability)
snmp-server community public RO
snmp-server community private RW
!
! CDP running (vulnerability)
!
line con 0
 exec-timeout 0 0
 ! timeout = never (vulnerability)
 logging synchronous
!
line vty 0 4
 ! Telnet allowed (vulnerability)
 transport input telnet ssh
 ! No access-class (vulnerability)
 ! No exec-timeout (vulnerability)
!
! No NTP server (vulnerability)
!
! No syslog configured (vulnerability)
!
end
"""


def get_mock_config() -> str:
    """Return the mock running-config string."""
    return MOCK_RUNNING_CONFIG
