SeedGenerator PROC USES eax edx
    call Randomize
    mov eax, 0FFFFFFFFh
    call RandomRange
    mov edx, eax
    call GetMseconds
    xor eax, edx
    INVOKE GenSeed, eax
    ret
SeedGenerator ENDP

BuildPassphrase PROC USES ebx esi edi, wordTotal:DWORD
    mov edi, OFFSET genBuf
    xor ebx, ebx
phraseLoop:
    cmp ebx, wordTotal
    jae phraseTail
    INVOKE GenNext, WORD_COUNT
    INVOKE NthString, OFFSET wordBlob, eax
    mov esi, eax
copyWord:
    mov al, [esi]
    test al, al
    jz wordCopied
    mov [edi], al
    inc esi
    inc edi
    jmp copyWord
wordCopied:
    inc ebx
    cmp ebx, wordTotal
    jae phraseTail
    mov BYTE PTR [edi], '-'
    inc edi
    jmp phraseLoop
phraseTail:
    sub BYTE PTR [genBuf], 32
    INVOKE GenFillDigits, edi, 2
    add edi, 2
    INVOKE GenNext, 6
    mov al, [tailSyms + eax]
    mov [edi], al
    mov BYTE PTR [edi + 1], 0
    INVOKE Str_length, OFFSET genBuf
    ret
BuildPassphrase ENDP

ShowGenerated PROC USES eax edx
    COLOR lightGreen
    SAY "Generated : "
    mov edx, OFFSET genBuf
    call WriteString
    call Crlf
    COLOR white
    INVOKE ScoreOf, OFFSET genBuf
    SAY "Score     : "
    call WriteDec
    SAY "  "
    call ShowVerdict
    call Crlf
    STAT "Entropy    : ", entropyBits
    ret
ShowGenerated ENDP

GenerateCustom PROC USES ebx
    LOCAL len:DWORD, flags:DWORD
    SAY   "                         Length (8-64): "
    INVOKE ReadNumber, MIN_GEN, MAX_PASS
    mov len, eax
    mov flags, 0
    ASKFLAG "                         Include uppercase letters (y/n)? ", FLAG_UPPER, flags
    ASKFLAG "                         Include lowercase letters (y/n)? ", FLAG_LOWER, flags
    ASKFLAG "                         Include digits (y/n)? ", FLAG_DIGIT, flags
    ASKFLAG "                         Include symbols (y/n)? ", FLAG_SYMBOL, flags
    ASKFLAG "                         Avoid look-alike characters (y/n)? ", FLAG_SAFE, flags
    test flags, FLAG_ALL
    jnz customBuild
    COLOR lightRed
    SAYLN "                         Select at least one character type."
    COLOR white
    ret
customBuild:
    INVOKE GenBuild, OFFSET genBuf, len, flags
    test eax, eax
    jnz customShow
    COLOR lightRed
    SAYLN "                         Generation failed. Check length and options."
    COLOR white
    ret
customShow:
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    call ShowGenerated
    INVOKE GenPoolSize, flags
    mov ebx, eax
    STAT "Pool size  : ", ebx
    ret
GenerateCustom ENDP

GeneratePhrase PROC
    SAY   "                         Number of words (3-6): "
    INVOKE ReadNumber, 3, 6
    INVOKE BuildPassphrase, eax
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    call ShowGenerated
    ret
GeneratePhrase ENDP

GenerateBatch PROC USES ebx esi
    SAY   "                         Length for each password (8-64): "
    INVOKE ReadNumber, MIN_GEN, MAX_PASS
    mov esi, eax
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    xor ebx, ebx
batchLoop:
    cmp ebx, 5
    jae batchDone
    INVOKE GenBuild, OFFSET genBuf, esi, FLAG_ALL
    SAY   "                         "
    mov eax, ebx
    inc eax
    call WriteDec
    SAY ". "
    mov edx, OFFSET genBuf
    call WriteString
    SAY "  ["
    INVOKE ScoreOf, OFFSET genBuf
    call WriteDec
    SAYLN "]"
    inc ebx
    jmp batchLoop
batchDone:
    ret
GenerateBatch ENDP

GeneratorMenu PROC
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
genLoop:
    COLOR red
    SAYLN "                         === Password Generator ==="
    SAYLN "                         1. Custom password"
    SAYLN "                         2. Passphrase"
    SAYLN "                         3. Batch of five strong passwords"
    SAYLN "                         0. Back"
    COLOR white
    SAY   "                         Choice: "
    INVOKE ReadNumber, 0, 3
    test eax, eax
    jz genExit
    cmp eax, 2
    jb genOne
    je genTwo
    call GenerateBatch
    call Crlf
    call WaitMsg
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
    jmp genLoop
genOne:
    call GenerateCustom
    call Crlf
    call WaitMsg
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
    jmp genLoop
genTwo:
    call GeneratePhrase
    call Crlf
    call WaitMsg
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
    jmp genLoop
genExit:
    ret
GeneratorMenu ENDP