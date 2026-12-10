; 0.7.5: bounded interactive numeric IPv4 HTTP address entry.
; Syntax: IPv4/path, optional http:// prefix. Port 80 only.
; DNS and HTTPS are not silently substituted.
url_open:
 mov byte [nav_no_history],0
 mov byte [nav_search],0
 mov byte [url_editing],1
 mov byte [url_shift],0
 mov byte [url_len],0
 mov byte [url_input],0
 mov esi,url_prompt
 jmp url_draw
url_key:
 cmp al,2ah
 je .shift_on
 cmp al,36h
 je .shift_on
 cmp al,0aah
 je .shift_off
 cmp al,0b6h
 je .shift_off
 test al,80h
 jnz main
 cmp al,1
 je .escape
 cmp al,1ch
 jne .not_enter
 cmp byte [nav_search],1
 je nav_search_submit
 jmp url_submit
.not_enter:
 cmp al,0eh
 je .back
 cmp al,58
 jae main
 mov [nav_last_scan],al
 movzx eax,al
 cmp byte [url_shift],1
 jne .normal
 mov al,[nav_shift_keys+eax]
 test al,al
 jnz .mapped
 movzx eax,byte [nav_last_scan]
 jmp .normal
.normal:
 mov al,[url_keys+eax]
 cmp byte [nav_search],1
 jne .mapped
 cmp byte [nav_last_scan],39h
 jne .mapped
 mov al,' '
.mapped:
 cmp byte [nav_search],1
 je .safe_char
 cmp al,33
 jb main
 cmp al,'#'
 je main
.safe_char:
 test al,al
 jz main
 movzx ecx,byte [url_len]
 cmp ecx,72
 jae main
 mov [url_input+ecx],al
 inc ecx
 mov byte [url_input+ecx],0
 mov [url_len],cl
 jmp .redraw
.back:
 cmp byte [url_len],0
 je main
 dec byte [url_len]
 movzx ecx,byte [url_len]
 mov byte [url_input+ecx],0
.redraw:
 mov esi,url_prompt
 cmp byte [nav_search],1
 jne .draw_prompt
 mov esi,nav_search_prompt
.draw_prompt:
 jmp url_draw
.shift_on:
 mov byte [url_shift],1
 jmp main
.shift_off:
 mov byte [url_shift],0
 jmp main
.escape:
 mov byte [nav_no_history],0
 mov byte [nav_search],0
 mov byte [url_editing],0
 jmp home
url_draw:
 cmp byte [diagnostic_mode],1
 je .keep_diag
 push esi
 call browser_chrome
 pop esi
.keep_diag:
 mov edi,0b8000h+160*4
 mov ecx,80*20-80
 mov ax,1f20h
 rep stosw
 mov edi,0b8000h+160*4
 call print
 mov edi,0b8000h+160*9
 mov esi,url_input
 call print
 jmp main

url_submit:
 ; FIX: report readiness before subnet-based numeric routing validation.
 cmp byte [dhcp_state],3
 jne .not_ready
 ; Parse exactly four decimal octets; no overflow, signs or empty fields.
 mov byte [url_https],0
 mov esi,url_input
 ; FIX: do not inspect stale bytes beyond a short NUL-terminated URL.
 cmp byte [url_len],0
 je .bad
 cmp byte [url_len],72
 ja .bad
 movzx ecx,byte [url_len]
 cmp byte [url_input+ecx],0
 jne .bad
 cmp ecx,4
 jb .parse
 cmp dword [esi],70747468h
 jne .parse
 cmp ecx,5
 jb .parse
 cmp byte [esi+4],'s'
 jne .http_prefix
 cmp ecx,9
 jb .parse
 cmp word [esi+5],2f3ah
 jne .parse
 cmp byte [esi+7],'/'
 jne .parse
 mov byte [url_https],1
 add esi,8
 jmp .parse
.http_prefix:
 cmp ecx,8
 jb .parse
 cmp word [esi+4],2f3ah
 jne .parse
 cmp byte [esi+6],'/'
 jne .parse
 add esi,7
.parse:
 mov [url_host_start],esi
 mov byte [url_is_name],0
 mov edx,esi
.scan_host:
 mov al,[edx]
 test al,al
 jz .scanned
 cmp al,'/'
 je .scanned
 ; FIX: DNS names are case insensitive; leave URL path case untouched.
 cmp al,'A'
 jb .lower_checked
 cmp al,'Z'
 ja .lower_checked
 or al,20h
 mov [edx],al
.lower_checked:
 cmp al,'a'
 jb .scan_next
 cmp al,'z'
 ja .scan_next
 mov byte [url_is_name],1
.scan_next:
 inc edx
 jmp .scan_host
.scanned:
 cmp byte [url_is_name],1
 je .hostname
 mov edi,url_ip
 mov ecx,4
.octet:
 xor eax,eax
 xor ebx,ebx
.digit:
 movzx edx,byte [esi]
 sub edx,'0'
 cmp edx,9
 ja .end_octet
 inc ebx
 cmp ebx,3
 ja .bad
 imul eax,10
 add eax,edx
 cmp eax,255
 ja .bad
 inc esi
 jmp .digit
.end_octet:
 test ebx,ebx
 jz .bad
 stosb
 dec ecx
 jz .host_done
 cmp byte [esi],'.'
 jne .bad
 inc esi
 jmp .octet
.hostname:
 mov esi,edx
.host_done:
 mov [url_host_end],esi
 cmp byte [esi],0
 je .path_ok
 cmp byte [esi],'/'
 jne .bad
.path_ok:
 mov [url_path],esi
 ; Reject control bytes and fragment markers regardless of input source.
 mov edx,esi
.path_check:
 mov al,[edx]
 test al,al
 jz .path_checked
 cmp al,33
 jb .bad
 cmp al,126
 ja .bad
 cmp al,'#'
 je .bad
 inc edx
 jmp .path_check
.path_checked:
 cmp byte [url_is_name],1
 je .network_checks
 cmp byte [url_https],1
 je .bad
 cmp dword [url_ip],0
 je .bad
 cmp dword [url_ip],0ffffffffh
 je .bad
 ; Only use established gateway routing; reject on-link destinations
 ; since the current transport has no per-host ARP cache.
 mov eax,dword [url_ip]
 xor eax,dword [local_ip]
 and eax,[dhcp_subnet]
 jz .bad
.network_checks:
 cmp byte [dhcp_state],3
 jne .not_ready
 cmp byte [gateway_known],1
 jne .not_ready
 cmp byte [tcp_state],1
 je .busy
 cmp byte [tcp_state],2
 je .busy
 cmp byte [dns_state],1
 je .busy
 cmp byte [dns_state],4
 je .busy
 cmp byte [url_is_name],1
 jne .build_request
 cmp dword [dhcp_dns_ip],0
 je .not_ready
 call url_encode_name
 jc .bad
.build_request:
 ; Construct bounded request from validated input (no CR/LF possible).
 mov edi,url_request
 mov esi,url_get
 mov ecx,url_get_end-url_get
 rep movsb
 mov esi,[url_path]
 cmp byte [esi],0
 jne .copy_path
 mov al,'/'
 stosb
 jmp .version
.copy_path:
 lodsb
 test al,al
 jz .version
 stosb
 jmp .copy_path
.version:
 mov esi,url_version
 mov ecx,url_version_end-url_version
 rep movsb
 mov esi,[url_host_start]
 mov ecx,[url_host_end]
 sub ecx,esi
 rep movsb
 mov esi,url_tail
 mov ecx,url_tail_end-url_tail
 rep movsb
 mov eax,edi
 sub eax,url_request
 mov [url_request_length],eax
 call nav_commit
 mov esi,[url_host_start]
 mov ecx,[url_host_end]
 sub ecx,esi
 mov [tls_hostname_len],ecx
 mov edi,tls_hostname
 rep movsb
 mov byte [edi],0
 mov al,[url_https]
 mov [tls_url_pending],al
 cmp byte [url_is_name],1
 jne .numeric
 mov byte [dns_custom],1
 mov byte [url_editing],0
 call dns_start_custom
 jmp nav_loading
.numeric:
 mov eax,[url_request_length]
 mov [http_request_len],eax
 mov dword [http_request_ptr],url_request
 mov eax,dword [url_ip]
 mov dword [remote_ip],eax
 mov word [tcp_remote_port],5000h
 mov byte [url_editing],0
 call tcp_syn_probe
 jmp nav_loading
.bad:
 mov byte [nav_no_history],0
 mov esi,url_bad
 jmp url_draw
.not_ready:
 mov byte [nav_no_history],0
 mov esi,url_not_ready
 jmp url_draw
.busy:
 mov byte [nav_no_history],0
 mov esi,url_busy
 jmp url_draw

; Encode bounded DNS labels. Input host is already limited to 72 bytes.
url_encode_name:
 mov esi,[url_host_start]
 mov edx,[url_host_end]
 mov edi,dns_question
.label:
 cmp esi,edx
 jae .bad
 mov ebx,edi
 inc edi
 xor ecx,ecx
.char:
 cmp esi,edx
 je .finish_label
 mov al,[esi]
 cmp al,'.'
 je .finish_label
 cmp al,'a'
 jb .digit
 cmp al,'z'
 jbe .store
.digit:
 cmp al,'0'
 jb .hyphen
 cmp al,'9'
 jbe .store
.hyphen:
 cmp al,'-'
 jne .bad
 test ecx,ecx
 jz .bad
.store:
 stosb
 inc esi
 inc ecx
 cmp ecx,63
 ja .bad
 jmp .char
.finish_label:
 test ecx,ecx
 jz .bad
 cmp byte [edi-1],'-'
 je .bad
 mov [ebx],cl
 cmp esi,edx
 je .finish
 inc esi
 jmp .label
.finish:
 xor eax,eax
 stosb
 mov ax,0100h
 stosw
 stosw
 mov eax,edi
 sub eax,dns_question
 mov [dns_question_len],eax
 clc
 ret
.bad:
 stc
 ret

url_https db 0
url_shift db 0
url_is_name db 0
url_request_length dd 0
url_prompt db 'OPEN HTTP / HTTPS ADDRESS',10,10,'Enter https://hostname/path or http://hostname/path.',10,'Enter: connect   Backspace: edit   Esc: cancel',10,0
url_bad db 'Invalid address. Use a hostname or remote IPv4 and /path.',10,'HTTPS requires a hostname; custom ports unsupported.',0
url_not_ready db 'Network not ready. Escape and check DHCP / ARP.',0
url_busy db 'Connection busy. Retry after timeout or Escape.',0
url_editing db 0
url_len db 0
url_ip dd 0
url_host_start dd 0
url_host_end dd 0
url_path dd 0
url_input rb 73
url_request rb 256
url_get db 'GET '
url_get_end:
url_version db ' HTTP/1.0',13,10,'Host: '
url_version_end:
url_tail db 13,10,'Accept-Encoding: identity',13,10,'Connection: close',13,10,13,10
url_tail_end:
; Set-1 unshifted scan code table. Only safe ASCII URL characters.
url_keys:
 db 0,0,49,50,51,52,53,54,55,56,57,48,45,0,0,0,113,119,101,114,116,121,117,105,111,112,0,0,0,0,97,115,100,102,103,104,106,107,108,0,0,0,0,0,122,120,99,118,98,110,109,0,46,47,0,0,0,0
