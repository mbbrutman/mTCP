; mTCP NetDrive (SHARED.ASM)
; Copyright (C) 2023-2026 Michael B. Brutman (mbbrutman@gmail.com)
; mTCP web page: http://www.brutman.com/mTCP/mTCP.html
;
;
; This file is part of mTCP.
;
; mTCP is free software: you can redistribute it and/or modify
; it under the terms of the GNU General Public License as published by
; the Free Software Foundation, either version 3 of the License, or
; (at your option) any later version.
;
; mTCP is distributed in the hope that it will be useful,
; but WITHOUT ANY WARRANTY; without even the implied warranty of
; MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
; GNU General Public License for more details.
;
; You should have received a copy of the GNU General Public License
; along with mTCP.  If not, see <http://www.gnu.org/licenses/>.
;
; Description: Data structures shared with the C program.



; Versions
;
; This version number is between the device driver and command line utility
; and is needed to ensure both sides are looking at the same shared data
; structures.
;
; 01 - Initial version (Nov 2023)
; 02 - Add support for multiple drive letters. (Feb 2024)
; 03 - Added a field for the simulated packet driver software interrupt. (Sept 2024)
; 04 - Further read-ahead work: Add an MTU, etc.
; 05 - Extensions for NetCD

SHARED_DATA_VERSION equ         5


; Network control data structure and per-unit data.  These are shared with
; the command line tool and need to stay synchronized with it.
;
; NetCD does not use unit_media_check, unit_bpb,
; unit_ra_delay, unit_max_write_size, unit_blocks_written

unit_data           struc
unit_media_check    db          ?               ; 0 (unknown), 1 (no change) or 0xff (changed)
unit_readonly       db          ?               ; If 1 unit is readonly
unit_server_ip      db          4 dup(?)        ; Server IP address
unit_server_port    dw          ?               ; Server UDP port number
unit_next_hop_mac   db          6 dup(?)        ; Next hop to get to this server
unit_session        dw          ?               ; Session number (assigned by server)
unit_sequence       dw          ?               ; UDP packet sequence number
unit_remote_name    db          40 dup(?)       ; Null terminated remote drive name
unit_bpb            db          size bpb dup(?) ; Drive parameter block for this unit
unit_max_readahead  db          0               ; Max read-ahead desired in blocks
unit_ra_delay       db          0               ; Desired Delay time in millisconds between RA blocks
unit_max_write_size db          0               ; Max write size in blocks
                    dw          ?
unit_vol_size       dd          ?               ; NetCD only: Volume size in 2K blocks
unit_leadout        dd          ?               ; NetCD only: Lead out in f/s/m format
unit_blocks_read    dd          ?
unit_blocks_written dd          ?
unit_blocks_retries dd          ?
unit_data           ends


; NetCD does not use net_shim_off, net_first_letter, net_connected_cnt, net_pkt_drv_int2,
; net_user_send_dly, net_pkt_send_dly. (Yet ...)

net_data           struc

net_segment        dw          0               ; (ReadOnly) Our code segment
net_receiver_off   dw          0               ; (ReadOnly) Packet receiver function offset
net_shim_off       dw          0               ; (ReadOnly) Packet driver shim offset
net_int_inst_off   dw          0               ; (ReadOnly) Interrupt instruction offset
net_units_start    dw          0               ; (Readonly) Offset to unit specific data
net_first_letter   db          0               ; (ReadOnly) Not valid for DOS 2.x
net_cdrom_units    db          0               ; (ReadOnly) Number of CD-ROM units
net_block_units    db          0               ; (ReadOnly) Number of NetDrive units
net_connected_cnt  db          0               ; How many drives are connected?

; NETDRIVE.EXE wipes everything after this

net_pkt_drv_hndl   dw          0               ; Packet driver handle
net_pkt_drv_int    db          0               ; Packet driver software interrupt
net_pkt_drv_int2   db          0               ; Shim software interrupt
                   db          0
net_pkt_recv_on    db          0               ; Are we receiving packets
net_pkt_timeout    dw          0               ; Timeout threshold
net_pkt_retries    dw          0               ; How many attempts

net_my_mtu         dw          0               ; MTU for this network
net_my_ip          db          4 dup(0)        ; My IP address
net_my_port        dw          0               ; My UDP port number
net_my_mac         db          6 dup(0)        ; MAC address of this machine

net_one_10th_ms    dw          0               ; 8253 counter difference for 1/10 ms.
net_user_send_dly  dw          0               ; User specified back-to-back packet send delay in tenths of a ms.
net_pkt_send_dly   dw          0               ; Computed send delay, unless forced to a value by the user.

net_c_r_total      dd          0               ; Total packets received
net_c_r_our_mac    dd          0               ; Packets sent to our MAC address
net_c_r_our_udp    dd          0               ; UDP from our server sent to us
net_c_s_arp_resp   dd          0               ; How many ARP responses have we sent?
net_c_send_errs    dd          0               ; How many times did the packet driver refuse to send?

net_arp_eye        db          "ARP RESP"      ; Eye catcher
net_arp_resp       pkt_arp     <>              ; Prebuilt ARP response

ifdef CHKSUM_TESTING
test_IP            dd          ?
test_UDP           dd          ?
endif

net_data           ends


