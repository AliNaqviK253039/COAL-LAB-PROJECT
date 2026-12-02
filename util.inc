ClassOf PROC
    cmp al, 'A'
    jb tryLower
    cmp al, 'Z'
    ja tryLower
    mov eax, 1
    ret
tryLower:
    cmp al, 'a'
    jb tryDigit
    cmp al, 'z'
    ja tryDigit
    mov eax, 2
    ret
tryDigit:
    cmp al, '0'
    jb trySymbol
    cmp al, '9'
    ja trySymbol
    mov eax, 3
    ret
trySymbol:
    cmp al, 33
    jb isOther
    cmp al, 126
    ja isOther
    mov eax, 4
    ret
isOther:
    xor eax, eax
    ret
ClassOf ENDP

ClassOfChar PROC, theChar:DWORD
    mov eax, theChar
    call ClassOf
    ret
ClassOfChar ENDP

ToLowerBuf PROC USES eax esi edi, pSrc:PTR BYTE, pDst:PTR BYTE
    mov esi, pSrc
    mov edi, pDst
lowLoop:
    mov al, [esi]
    cmp al, 'A'
    jb storeIt
    cmp al, 'Z'
    ja storeIt
    add al, 32
storeIt:
    mov [edi], al
    test al, al
    jz lowDone
    inc esi
    inc edi
    jmp lowLoop
lowDone:
    ret
ToLowerBuf ENDP

StrEq PROC, pA:PTR BYTE, pB:PTR BYTE
    INVOKE Str_compare, pA, pB
    je sameStr
    xor eax, eax
    ret
sameStr:
    mov eax, 1
    ret
StrEq ENDP

ReadLine PROC USES ecx edx, pBuf:PTR BYTE, maxLen:DWORD
    mov edx, pBuf
    mov ecx, maxLen
    call ReadString
    ret
ReadLine ENDP

ReadSecret PROC USES ebx ecx edx esi, pBuf:PTR BYTE, maxLen:DWORD
    mov esi, pBuf
    xor ebx, ebx
secLoop:
    call ReadChar
    cmp al, 13
    je secDone
    cmp al, 10
    je secDone
    cmp al, 8
    je secBack
    cmp al, 32
    jb secLoop
    cmp al, 126
    ja secLoop
    cmp ebx, maxLen
    jae secLoop
    mov [esi + ebx], al
    inc ebx
    mov al, '*'
    call WriteChar
    jmp secLoop
secBack:
    test ebx, ebx
    jz secLoop
    dec ebx
    mov al, 8
    call WriteChar
    mov al, ' '
    call WriteChar
    mov al, 8
    call WriteChar
    jmp secLoop
secDone:
    mov BYTE PTR [esi + ebx], 0
    call Crlf
    mov eax, ebx
    ret
ReadSecret ENDP

ReadYesNo PROC
ynLoop:
    call ReadChar
    or al, 20h
    cmp al, 'y'
    je ynYes
    cmp al, 'n'
    jne ynLoop
    call WriteChar
    call Crlf
    xor eax, eax
    ret
ynYes:
    call WriteChar
    call Crlf
    mov eax, 1
    ret
ReadYesNo ENDP

ReadNumber PROC USES edx, lo:SDWORD, hi:SDWORD
numLoop:
    call ReadInt
    jo numBad
    cmp eax, lo
    jl numBad
    cmp eax, hi
    jg numBad
    ret
numBad:
    COLOR lightRed
    SAY "Invalid input. Allowed range: "
    mov eax, lo
    call WriteInt
    SAY " to "
    mov eax, hi
    call WriteInt
    call Crlf
    COLOR white
    SAY "Try again: "
    jmp numLoop
ReadNumber ENDP

HashString PROC USES ebx ecx esi, pStr:PTR BYTE, salt:DWORD
    mov esi, pStr
    mov eax, salt
    xor eax, 811C9DC5h
    mov ebx, 01000193h
hashLoop:
    movzx ecx, BYTE PTR [esi]
    test ecx, ecx
    jz hashDone
    xor eax, ecx
    imul eax, ebx
    rol eax, 5
    inc esi
    jmp hashLoop
hashDone:
    ret
HashString ENDP

NthString PROC USES ecx esi, pBlob:PTR BYTE, index:DWORD
    mov esi, pBlob
    mov ecx, index
nthLoop:
    test ecx, ecx
    jz nthDone
nthSkip:
    lodsb
    test al, al
    jnz nthSkip
    dec ecx
    jmp nthLoop
nthDone:
    mov eax, esi
    ret
NthString ENDP

PrintBar PROC USES eax ecx, filled:DWORD, total:DWORD
    mov al, '['
    call WriteChar
    xor ecx, ecx
barLoop:
    cmp ecx, total
    jae barEnd
    mov al, '#'
    cmp ecx, filled
    jb barPut
    mov al, '-'
barPut:
    call WriteChar
    inc ecx
    jmp barLoop
barEnd:
    mov al, ']'
    call WriteChar
    ret
PrintBar ENDP

PrintRule PROC USES eax ecx
    mov ecx, 46
    mov al, '-'
ruleLoop:
    call WriteChar
    loop ruleLoop
    call Crlf
    ret
PrintRule ENDP

ShowBanner PROC
    COLOR white
    SAY "                         "
    call PrintRule
    SAYLN "                           PASSWORD STRENGTH ANALYZER AND GENERATOR"
    SAYLN "                           with Authentication"
    SAY "                         "
    call PrintRule
    COLOR yellow
    ret
ShowBanner ENDP

CountClassIn PROC USES ebx ecx esi, pStr:PTR BYTE, cls:DWORD
    mov esi, pStr
    xor ebx, ebx
ccLoop:
    mov al, [esi]
    test al, al
    jz ccDone
    call ClassOf
    cmp eax, cls
    jne ccNext
    inc ebx
ccNext:
    inc esi
    jmp ccLoop
ccDone:
    mov eax, ebx
    ret
CountClassIn ENDP

CountInSet PROC USES ebx ecx edx esi, pStr:PTR BYTE, pSet:PTR BYTE
    mov esi, pStr
    xor ebx, ebx
cisLoop:
    mov al, [esi]
    test al, al
    jz cisDone
    mov edx, pSet
cisScan:
    mov cl, [edx]
    test cl, cl
    jz cisNext
    cmp cl, al
    jne cisStep
    inc ebx
    jmp cisNext
cisStep:
    inc edx
    jmp cisScan
cisNext:
    inc esi
    jmp cisLoop
cisDone:
    mov eax, ebx
    ret
CountInSet ENDP

CountChar PROC USES ebx esi, pStr:PTR BYTE, theChar:DWORD
    mov esi, pStr
    xor ebx, ebx
cchLoop:
    mov al, [esi]
    test al, al
    jz cchDone
    cmp al, BYTE PTR theChar
    jne cchNext
    inc ebx
cchNext:
    inc esi
    jmp cchLoop
cchDone:
    mov eax, ebx
    ret
CountChar ENDP