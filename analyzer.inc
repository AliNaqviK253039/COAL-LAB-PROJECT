AnalyzePassword PROC USES ebx ecx edx esi edi, pStr:PTR BYTE
    LOCAL prev:SDWORD, run:DWORD, dir:SDWORD, seqRun:DWORD
    cld
    mov edi, OFFSET statBlock
    mov ecx, STAT_DWORDS
    xor eax, eax
    rep stosd
    mov edi, OFFSET seenTbl
    mov ecx, 256
    rep stosb
    INVOKE Str_length, pStr
    mov passLen, eax
    mov prev, -1000
    mov run, 0
    mov dir, 0
    mov seqRun, 1
    mov maxRun, 1
    mov esi, pStr
scanLoop:
    movzx ebx, BYTE PTR [esi]
    test ebx, ebx
    jz scanDone
    mov eax, ebx
    call ClassOf
    dec eax
    jns haveIdx
    mov eax, 4
haveIdx:
    inc DWORD PTR [cntUpper + eax * 4]
    cmp BYTE PTR [seenTbl + ebx], 0
    jne seenAlready
    mov BYTE PTR [seenTbl + ebx], 1
    inc distinctCnt
seenAlready:
    mov eax, ebx
    sub eax, prev
    jnz diffChar
    inc run
    mov ecx, run
    cmp ecx, maxRun
    jbe resetSeq
    mov maxRun, ecx
resetSeq:
    mov dir, 0
    mov seqRun, 1
    jmp nextChar
diffChar:
    mov run, 1
    cmp eax, 1
    je stepOk
    cmp eax, -1
    je stepOk
    mov dir, 0
    mov seqRun, 1
    jmp nextChar
stepOk:
    cmp eax, dir
    jne newDir
    inc seqRun
    cmp seqRun, 3
    jne nextChar
    inc seqCount
    jmp nextChar
newDir:
    mov dir, eax
    mov seqRun, 2
nextChar:
    mov prev, ebx
    inc esi
    jmp scanLoop
scanDone:
    INVOKE ToLowerBuf, pStr, OFFSET lowBuf
    mov esi, OFFSET commonBlob
commonLoop:
    cmp BYTE PTR [esi], 0
    je commonDone
    INVOKE Str_compare, ADDR lowBuf, esi
    je commonHit
    INVOKE Str_length, esi
    inc eax
    add esi, eax
    jmp commonLoop
commonHit:
    mov isCommon, 1
commonDone:
    xor ecx, ecx
    xor edx, edx
    cmp cntUpper, 0
    je skipUp
    inc ecx
    add edx, 26
skipUp:
    cmp cntLower, 0
    je skipLow
    inc ecx
    add edx, 26
skipLow:
    cmp cntDigit, 0
    je skipDigit
    inc ecx
    add edx, 10
skipDigit:
    cmp cntSymbol, 0
    je skipSym
    inc ecx
    add edx, 32
skipSym:
    cmp cntOther, 0
    je skipOther
    inc edx
skipOther:
    mov classCount, ecx
    mov poolSize, edx
    mov ebx, 332
    cmp edx, 10
    jbe bitsKnown
    mov ebx, 470
    cmp edx, 26
    jbe bitsKnown
    mov ebx, 517
    cmp edx, 36
    jbe bitsKnown
    mov ebx, 570
    cmp edx, 52
    jbe bitsKnown
    mov ebx, 595
    cmp edx, 62
    jbe bitsKnown
    mov ebx, 613
    cmp edx, 70
    jbe bitsKnown
    mov ebx, 657
bitsKnown:
    mov eax, passLen
    mul ebx
    mov ecx, 100
    div ecx
    mov entropyBits, eax
    ret
AnalyzePassword ENDP

ComputeScore PROC USES ebx ecx edx
    cmp passLen, 0
    jne hasLen
    xor eax, eax
    mov scoreVal, eax
    ret
hasLen:
    mov ebx, passLen
    cmp ebx, 16
    jbe lenCap
    mov ebx, 16
lenCap:
    lea eax, [ebx + ebx * 2]
    mov ecx, classCount
    shl ecx, 3
    add eax, ecx
    cmp passLen, 12
    jb noLenBonus
    add eax, 10
noLenBonus:
    mov ecx, distinctCnt
    shl ecx, 2
    mov edx, passLen
    lea edx, [edx + edx * 2]
    cmp ecx, edx
    jb noDiversity
    add eax, 10
noDiversity:
    cmp maxRun, 3
    jb noRunPenalty
    sub eax, 10
noRunPenalty:
    mov ecx, seqCount
    cmp ecx, 3
    jbe seqCapped
    mov ecx, 3
seqCapped:
    lea ecx, [ecx + ecx * 4]
    sub eax, ecx
    cmp passLen, 8
    jae lenOk
    cmp eax, 20
    jle lenOk
    mov eax, 20
lenOk:
    cmp isCommon, 0
    je notCommon
    mov eax, 5
notCommon:
    test eax, eax
    jns notNeg
    xor eax, eax
notNeg:
    cmp eax, 100
    jbe scoreDone
    mov eax, 100
scoreDone:
    mov scoreVal, eax
    ret
ComputeScore ENDP

GetVerdict PROC
    mov eax, scoreVal
    cmp eax, SCORE_STRONG
    jae verdictStrong
    cmp eax, SCORE_MEDIUM
    jae verdictMedium
    xor eax, eax
    ret
verdictMedium:
    mov eax, 1
    ret
verdictStrong:
    mov eax, 2
    ret
GetVerdict ENDP

ScoreOf PROC, pStr:PTR BYTE
    INVOKE AnalyzePassword, pStr
    call ComputeScore
    ret
ScoreOf ENDP

ShowVerdict PROC USES eax
    call GetVerdict
    cmp eax, 1
    je showMedium
    ja showStrong
    COLOR Green
    SAY "WEAK"
    jmp showEnd
showMedium:
    COLOR yellow
    SAY "MEDIUM"
    jmp showEnd
showStrong:
    COLOR lightGreen
    SAY "STRONG"
showEnd:
    COLOR white
    ret
ShowVerdict ENDP

ShowTips PROC USES eax ebx
    xor ebx, ebx
    cmp passLen, 12
    jae tipUpper
    SAYLN "  - Use at least 12 characters."
    inc ebx
tipUpper:
    cmp cntUpper, 0
    jne tipLower
    SAYLN "  - Add uppercase letters."
    inc ebx
tipLower:
    cmp cntLower, 0
    jne tipDigit
    SAYLN "  - Add lowercase letters."
    inc ebx
tipDigit:
    cmp cntDigit, 0
    jne tipSymbol
    SAYLN "  - Add digits."
    inc ebx
tipSymbol:
    cmp cntSymbol, 0
    jne tipRun
    SAYLN "  - Add symbols such as @ # $ %."
    inc ebx
tipRun:
    cmp maxRun, 3
    jb tipSeq
    SAYLN "  - Avoid repeating one character three or more times."
    inc ebx
tipSeq:
    cmp seqCount, 0
    je tipCommon
    SAYLN "  - Avoid sequences such as abc or 321."
    inc ebx
tipCommon:
    cmp isCommon, 0
    je tipDone
    SAYLN "  - This is a very common password. Do not use it."
    inc ebx
tipDone:
    test ebx, ebx
    jnz tipExit
    SAYLN "  - No improvements needed."
tipExit:
    ret
ShowTips ENDP

ShowReport PROC USES eax ecx edx
    call Crlf
    SAYLN "----- Password Analysis -----"
    STAT "Length             : ", passLen
    STAT "Uppercase letters  : ", cntUpper
    STAT "Lowercase letters  : ", cntLower
    STAT "Digits             : ", cntDigit
    STAT "Symbols            : ", cntSymbol
    STAT "Unique characters  : ", distinctCnt
    STAT "Longest repeat run : ", maxRun
    STAT "Sequences found    : ", seqCount
    STAT "Character pool     : ", poolSize
    STAT "Entropy (bits)     : ", entropyBits
    SAY "Common password   : "
    cmp isCommon, 0
    je notCommonMsg
    SAYLN "YES"
    jmp commonMsgDone
notCommonMsg:
    SAYLN "no"
commonMsgDone:
    STAT "Score (0-100)      : ", scoreVal
    mov eax, scoreVal
    xor edx, edx
    mov ecx, 5
    div ecx
    SAY "Meter             : "
    INVOKE PrintBar, eax, 20
    call Crlf
    SAY "Rating            : "
    call ShowVerdict
    call Crlf
    SAYLN "Suggestions:"
    call ShowTips
    call Crlf
    ret
ShowReport ENDP

AnalyzerMenu PROC
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
anLoop:
    COLOR red
    SAYLN "                         === Password Strength Analyzer ==="
    SAYLN "                         1. Type password (visible)"
    SAYLN "                         2. Type password (hidden)"
    SAYLN "                         0. Back"
    COLOR white
    SAY   "                         Choice: "
    INVOKE ReadNumber, 0, 2
    test eax, eax
    jz anExit
    cmp eax, 2
    je anHidden
    SAY   "                         Password: "
    INVOKE ReadLine, OFFSET passBuf, MAX_PASS
    jmp anRun
anHidden:
    SAY   "                         Password: "
    INVOKE ReadSecret, OFFSET passBuf, MAX_PASS
anRun:
    test eax, eax
    jnz anHave
    COLOR lightRed
    SAYLN "                         Empty password."
    COLOR white
    call WaitMsg
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
    jmp anLoop
anHave:
    INVOKE ScoreOf, OFFSET passBuf
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 2
    mov dl, 0
    call Gotoxy
    call ShowReport
    call WaitMsg
    mov eax, white + (blue * 16)
    call SetTextColor
    call Clrscr
    mov dh, 3
    mov dl, 0
    call Gotoxy
    jmp anLoop
anExit:
    ret
AnalyzerMenu ENDP