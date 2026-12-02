SlotName PROC, slot:DWORD
    mov eax, slot
    imul eax, eax, NAME_LEN + 1
    add eax, OFFSET userNames
    ret
SlotName ENDP

AuthReset PROC USES eax ecx edi
    cld
    mov edi, OFFSET userBlock
    mov ecx, USER_BYTES
    xor eax, eax
    rep stosb
    ret
AuthReset ENDP

AuthCount PROC USES ebx
    xor eax, eax
    xor ebx, ebx
countLoop:
    cmp ebx, MAX_USERS
    jae countDone
    cmp DWORD PTR [userUsed + ebx * 4], 0
    je countNext
    inc eax
countNext:
    inc ebx
    jmp countLoop
countDone:
    ret
AuthCount ENDP

FindUser PROC USES ebx, pName:PTR BYTE
    xor ebx, ebx
findLoop:
    cmp ebx, MAX_USERS
    jae findNone
    cmp DWORD PTR [userUsed + ebx * 4], 0
    je findNext
    INVOKE SlotName, ebx
    INVOKE Str_compare, pName, eax
    je findHit
findNext:
    inc ebx
    jmp findLoop
findHit:
    mov eax, ebx
    ret
findNone:
    mov eax, -1
    ret
FindUser ENDP

FindFree PROC USES ebx
    xor ebx, ebx
freeLoop:
    cmp ebx, MAX_USERS
    jae freeNone
    cmp DWORD PTR [userUsed + ebx * 4], 0
    je freeHit
    inc ebx
    jmp freeLoop
freeHit:
    mov eax, ebx
    ret
freeNone:
    mov eax, -1
    ret
FindFree ENDP

ValidName PROC USES ebx esi, pName:PTR BYTE
    INVOKE Str_length, pName
    cmp eax, 3
    jb nameBad
    cmp eax, NAME_LEN
    ja nameBad
    mov esi, pName
nameLoop:
    mov al, [esi]
    test al, al
    jz nameGood
    mov bl, al
    cmp bl, '_'
    je nameNext
    call ClassOf
    test eax, eax
    jz nameBad
    cmp eax, 4
    je nameBad
nameNext:
    inc esi
    jmp nameLoop
nameGood:
    mov eax, 1
    ret
nameBad:
    xor eax, eax
    ret
ValidName ENDP

StoreCredentials PROC USES ebx edx, slot:DWORD, pName:PTR BYTE, pPass:PTR BYTE
    INVOKE SlotName, slot
    INVOKE Str_copy, pName, eax
    mov ebx, slot
    call GetMseconds
    mov edx, ebx
    inc edx
    mov ecx, 9E3779B1h
    imul edx, ecx
    xor eax, edx
    mov [userSalt + ebx * 4], eax
    INVOKE HashString, pPass, eax
    mov [userHash + ebx * 4], eax
    mov DWORD PTR [userUsed + ebx * 4], 1
    mov DWORD PTR [userFails + ebx * 4], 0
    mov DWORD PTR [userLocked + ebx * 4], 0
    mov DWORD PTR [userLogins + ebx * 4], 0
    ret
StoreCredentials ENDP

AuthRegister PROC USES ebx, pName:PTR BYTE, pPass:PTR BYTE
    INVOKE ValidName, pName
    test eax, eax
    jz regBadName
    INVOKE FindUser, pName
    cmp eax, -1
    jne regExists
    INVOKE FindFree
    cmp eax, -1
    je regFull
    mov ebx, eax
    INVOKE Str_compare, pName, pPass
    je regWeak
    INVOKE ScoreOf, pPass
    cmp eax, SCORE_MEDIUM
    jb regWeak
    INVOKE StoreCredentials, ebx, pName, pPass
    xor eax, eax
    ret
regExists:
    mov eax, 1
    ret
regFull:
    mov eax, 2
    ret
regBadName:
    mov eax, 3
    ret
regWeak:
    mov eax, 4
    ret
AuthRegister ENDP

AuthLogin PROC USES ebx, pName:PTR BYTE, pPass:PTR BYTE
    INVOKE FindUser, pName
    cmp eax, -1
    je loginNoUser
    mov ebx, eax
    cmp DWORD PTR [userLocked + ebx * 4], 0
    jne loginLocked
    INVOKE HashString, pPass, [userSalt + ebx * 4]
    cmp eax, [userHash + ebx * 4]
    jne loginWrong
    mov DWORD PTR [userFails + ebx * 4], 0
    inc DWORD PTR [userLogins + ebx * 4]
    xor eax, eax
    ret
loginNoUser:
    mov eax, 1
    ret
loginWrong:
    inc DWORD PTR [userFails + ebx * 4]
    cmp DWORD PTR [userFails + ebx * 4], MAX_TRIES
    jb loginWrongOnly
    mov DWORD PTR [userLocked + ebx * 4], 1
    mov eax, 3
    ret
loginWrongOnly:
    mov eax, 2
    ret
loginLocked:
    mov eax, 3
    ret
AuthLogin ENDP

AuthUnlock PROC USES ebx, pName:PTR BYTE
    INVOKE FindUser, pName
    cmp eax, -1
    je unlockNone
    mov ebx, eax
    mov DWORD PTR [userLocked + ebx * 4], 0
    mov DWORD PTR [userFails + ebx * 4], 0
    xor eax, eax
    ret
unlockNone:
    mov eax, 1
    ret
AuthUnlock ENDP

AuthChangePass PROC USES ebx, pName:PTR BYTE, pOld:PTR BYTE, pNew:PTR BYTE
    INVOKE AuthLogin, pName, pOld
    test eax, eax
    jnz chgLoginFail
    INVOKE Str_compare, pOld, pNew
    je chgSame
    INVOKE Str_compare, pName, pNew
    je chgWeak
    INVOKE ScoreOf, pNew
    cmp eax, SCORE_MEDIUM
    jb chgWeak
    INVOKE FindUser, pName
    mov ebx, eax
    push DWORD PTR [userLogins + ebx * 4]
    INVOKE StoreCredentials, ebx, pName, pNew
    pop DWORD PTR [userLogins + ebx * 4]
    xor eax, eax
    ret
chgLoginFail:
    mov eax, 1
    ret
chgWeak:
    mov eax, 4
    ret
chgSame:
    mov eax, 5
    ret
AuthChangePass ENDP

AuthDelete PROC USES ebx, pName:PTR BYTE, pPass:PTR BYTE
    INVOKE AuthLogin, pName, pPass
    test eax, eax
    jnz delFail
    INVOKE FindUser, pName
    mov ebx, eax
    mov DWORD PTR [userUsed + ebx * 4], 0
    mov DWORD PTR [userHash + ebx * 4], 0
    mov DWORD PTR [userSalt + ebx * 4], 0
    mov DWORD PTR [userFails + ebx * 4], 0
    mov DWORD PTR [userLocked + ebx * 4], 0
    mov DWORD PTR [userLogins + ebx * 4], 0
    INVOKE SlotName, ebx
    mov BYTE PTR [eax], 0
    xor eax, eax
    ret
delFail:
    mov eax, 1
    ret
AuthDelete ENDP

AuthList PROC USES eax ebx edx
    call Crlf
    SAYLN "----- Registered Accounts -----"
    xor ebx, ebx
listLoop:
    cmp ebx, MAX_USERS
    jae listDone
    cmp DWORD PTR [userUsed + ebx * 4], 0
    je listNext
    mov eax, ebx
    inc eax
    call WriteDec
    SAY ". "
    INVOKE SlotName, ebx
    mov edx, eax
    call WriteString
    SAY "  status: "
    cmp DWORD PTR [userLocked + ebx * 4], 0
    je listActive
    COLOR lightRed
    SAY "LOCKED"
    jmp listStatusDone
listActive:
    COLOR lightGreen
    SAY "active"
listStatusDone:
    COLOR white
    SAY "  logins: "
    mov eax, [userLogins + ebx * 4]
    call WriteDec
    SAY "  hash: "
    mov eax, [userHash + ebx * 4]
    call WriteHex
    call Crlf
listNext:
    inc ebx
    jmp listLoop
listDone:
    call AuthCount
    test eax, eax
    jnz listEnd
    SAYLN "No accounts registered."
listEnd:
    ret
AuthList ENDP

ReportRegister PROC USES eax, code:DWORD
    cmp code, 0
    jne rrFail
    COLOR lightGreen
    SAYLN "Account created successfully."
    COLOR white
    ret
rrFail:
    COLOR lightRed
    cmp code, 1
    jne rrNotExists
    SAYLN "That username is already taken."
    jmp rrEnd
rrNotExists:
    cmp code, 2
    jne rrNotFull
    SAYLN "The account database is full."
    jmp rrEnd
rrNotFull:
    cmp code, 3
    jne rrWeak
    SAYLN "Username must be 3-16 letters, digits or underscores."
    jmp rrEnd
rrWeak:
    SAYLN "Password rejected: it must rate at least MEDIUM."
rrEnd:
    COLOR white
    ret
ReportRegister ENDP

RegisterMenu PROC
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
    SAYLN "                         === Register ==="
    SAY   "                         Username: "
    INVOKE ReadLine, OFFSET nameBuf, NAME_LEN
    SAY   "                         Password: "
    INVOKE ReadSecret, OFFSET passBuf, MAX_PASS
    SAY   "                         Confirm : "
    INVOKE ReadSecret, OFFSET confirmBuf, MAX_PASS
    INVOKE Str_compare, OFFSET passBuf, OFFSET confirmBuf
    je regMatch
    COLOR lightRed
    SAYLN "                         Passwords do not match."
    COLOR white
    call WaitMsg
    ret
regMatch:
    INVOKE AuthRegister, OFFSET nameBuf, OFFSET passBuf
    INVOKE ReportRegister, eax
    cmp eax, 4
    jne regMenuEnd
    INVOKE ScoreOf, OFFSET passBuf
    call ShowTips
regMenuEnd:
    call WaitMsg
    ret
RegisterMenu ENDP

SessionMenu PROC USES ebx
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
sessLoop:
    COLOR lightGreen
    SAY   "                         === Logged in as "
    mov edx, OFFSET nameBuf
    call WriteString
    SAYLN " ==="
    COLOR red
    SAYLN "                         1. Change password"
    SAYLN "                         2. Delete account"
    SAYLN "                         3. Account info"
    SAYLN "                         0. Logout"
    COLOR white
    SAY   "                         Choice: "
    INVOKE ReadNumber, 0, 3
    test eax, eax
    jz sessExit
    cmp eax, 2
    jb sessChange
    je sessDelete
    INVOKE FindUser, OFFSET nameBuf
    mov ebx, eax
    STAT "                         Successful logins : ", [userLogins + ebx * 4]
    STAT "                         Failed attempts   : ", [userFails + ebx * 4]
    call WaitMsg
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
    jmp sessLoop
sessChange:
    SAY   "                         Current password: "
    INVOKE ReadSecret, OFFSET passBuf, MAX_PASS
    SAY   "                         New password    : "
    INVOKE ReadSecret, OFFSET newBuf, MAX_PASS
    SAY   "                         Confirm new     : "
    INVOKE ReadSecret, OFFSET confirmBuf, MAX_PASS
    INVOKE Str_compare, OFFSET newBuf, OFFSET confirmBuf
    jne sessMismatch
    INVOKE AuthChangePass, OFFSET nameBuf, OFFSET passBuf, OFFSET newBuf
    test eax, eax
    jnz sessChangeFail
    COLOR lightGreen
    SAYLN "                         Password changed."
    COLOR white
    call WaitMsg
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
    jmp sessLoop
sessChangeFail:
    COLOR lightRed
    cmp eax, 4
    je sessWeak
    cmp eax, 5
    je sessSame
    SAYLN "                         Current password is incorrect."
    jmp sessChangeEnd
sessWeak:
    SAYLN "                         New password is too weak."
    jmp sessChangeEnd
sessSame:
    SAYLN "                         New password must differ from the old one."
sessChangeEnd:
    COLOR white
    call WaitMsg
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
    jmp sessLoop
sessMismatch:
    COLOR lightRed
    SAYLN "                         New passwords do not match."
    COLOR white
    call WaitMsg
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
    jmp sessLoop
sessDelete:
    SAY   "                         Delete this account permanently (y/n)? "
    call ReadYesNo
    test eax, eax
    jz sessLoopRedraw
    SAY   "                         Password: "
    INVOKE ReadSecret, OFFSET passBuf, MAX_PASS
    INVOKE AuthDelete, OFFSET nameBuf, OFFSET passBuf
    test eax, eax
    jnz sessDeleteFail
    COLOR lightGreen
    SAYLN "                         Account deleted."
    COLOR white
    call WaitMsg
    jmp sessExit
sessDeleteFail:
    COLOR lightRed
    SAYLN "                         Incorrect password. Account kept."
    COLOR white
    call WaitMsg
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
    jmp sessLoop
sessLoopRedraw:
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
    jmp sessLoop
sessExit:
    ret
SessionMenu ENDP

LoginMenu PROC USES ebx
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
    SAYLN "                         === Login ==="
    SAY   "                         Username: "
    INVOKE ReadLine, OFFSET nameBuf, NAME_LEN
loginTry:
    SAY   "                         Password: "
    INVOKE ReadSecret, OFFSET passBuf, MAX_PASS
    INVOKE AuthLogin, OFFSET nameBuf, OFFSET passBuf
    test eax, eax
    jz loginSuccess
    cmp eax, 2
    je loginRetry
    COLOR lightRed
    cmp eax, 1
    je loginUnknown
    SAYLN "                         Account is LOCKED. Ask an administrator to unlock it."
    jmp loginFailEnd
loginUnknown:
    SAYLN "                         No such user."
loginFailEnd:
    COLOR white
    call WaitMsg
    ret
loginRetry:
    INVOKE FindUser, OFFSET nameBuf
    mov ebx, eax
    mov eax, MAX_TRIES
    sub eax, [userFails + ebx * 4]
    COLOR lightRed
    SAY   "                         Wrong password. Attempts left: "
    call WriteDec
    call Crlf
    COLOR white
    jmp loginTry
loginSuccess:
    call SessionMenu
    ret
LoginMenu ENDP

UnlockMenu PROC
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
    SAYLN "                         === Administrator Unlock ==="
    SAY   "                         Admin PIN: "
    INVOKE ReadNumber, 0, 99999
    cmp eax, ADMIN_PIN
    je pinOk
    COLOR lightRed
    SAYLN "                         Wrong PIN."
    COLOR white
    call WaitMsg
    ret
pinOk:
    SAY   "                         Username to unlock: "
    INVOKE ReadLine, OFFSET nameBuf, NAME_LEN
    INVOKE AuthUnlock, OFFSET nameBuf
    test eax, eax
    jnz unlockMissing
    COLOR lightGreen
    SAYLN "                         Account unlocked."
    COLOR white
    call WaitMsg
    ret
unlockMissing:
    COLOR lightRed
    SAYLN "                         No such user."
    COLOR white
    call WaitMsg
    ret
UnlockMenu ENDP

AuthMenu PROC
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
authLoop:
    COLOR red
    SAYLN "                         === Authentication ==="
    SAYLN "                         1. Register"
    SAYLN "                         2. Login"
    SAYLN "                         3. List accounts"
    SAYLN "                         4. Unlock account (admin)"
    SAYLN "                         0. Back"
    COLOR white
    SAY   "                         Choice: "
    INVOKE ReadNumber, 0, 4
    test eax, eax
    jz authExit
    cmp eax, 2
    jb authReg
    je authLog
    cmp eax, 3
    je authLst
    call UnlockMenu
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
    jmp authLoop
authReg:
    call RegisterMenu
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
    jmp authLoop
authLog:
    call LoginMenu
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
    jmp authLoop
authLst:
    call AuthList
    call WaitMsg
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
    jmp authLoop
authExit:
    ret
AuthMenu ENDP