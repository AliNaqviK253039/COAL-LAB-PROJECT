
INCLUDE Irvine32.inc

GenSeed PROTO STDCALL, seed:DWORD
GenNext PROTO STDCALL, limit:DWORD
GenBuild PROTO STDCALL, dest:PTR BYTE, len:DWORD, flags:DWORD
GenPoolSize PROTO STDCALL, flags:DWORD
GenFillDigits PROTO STDCALL, dest:PTR BYTE, count:DWORD

MAX_PASS        EQU 64
MIN_GEN         EQU 8
MAX_USERS       EQU 5
NAME_LEN        EQU 16
MAX_TRIES       EQU 3
ADMIN_PIN       EQU 4821
FLAG_UPPER      EQU 1
FLAG_LOWER      EQU 2
FLAG_DIGIT      EQU 4
FLAG_SYMBOL     EQU 8
FLAG_SAFE       EQU 16
FLAG_ALL        EQU 15
SCORE_MEDIUM    EQU 40
SCORE_STRONG    EQU 70
WORD_COUNT      EQU 32

SAY MACRO txt:REQ
    LOCAL s
    .data
    s BYTE txt, 0
    .code
    push edx
    mov edx, OFFSET s
    call WriteString
    pop edx
ENDM

SAYLN MACRO txt:REQ
    SAY txt
    call Crlf
ENDM

COLOR MACRO c:REQ
    push eax
    mov eax, c + (blue * 16)    ; text color | blue background
    call SetTextColor
    pop eax
ENDM

STAT MACRO txt:REQ, var:REQ
    SAY txt
    mov eax, var
    call WriteDec
    call Crlf
ENDM

ASKFLAG MACRO txt:REQ, bit:REQ, dest:REQ
    LOCAL skip
    SAY txt
    call ReadYesNo
    test eax, eax
    jz skip
    or dest, bit
skip:
ENDM


.data
passBuf         BYTE MAX_PASS + 1 dup(0)
confirmBuf      BYTE MAX_PASS + 1 dup(0)
newBuf          BYTE MAX_PASS + 1 dup(0)
nameBuf         BYTE NAME_LEN + 1 dup(0)
genBuf          BYTE MAX_PASS + 1 dup(0)
keepBuf         BYTE MAX_PASS + 1 dup(0)
lowBuf          BYTE MAX_PASS + 1 dup(0)

statBlock       LABEL DWORD
cntUpper        DWORD 0
cntLower        DWORD 0
cntDigit        DWORD 0
cntSymbol       DWORD 0
cntOther        DWORD 0
passLen         DWORD 0
distinctCnt     DWORD 0
maxRun          DWORD 0
seqCount        DWORD 0
isCommon        DWORD 0
classCount      DWORD 0
poolSize        DWORD 0
entropyBits     DWORD 0
scoreVal        DWORD 0
STAT_DWORDS     EQU ($ - statBlock) / 4

seenTbl         BYTE 256 dup(0)

commonBlob      BYTE "password", 0, "123456", 0, "12345678", 0, "qwerty", 0
                BYTE "abc123", 0, "letmein", 0, "admin", 0, "welcome", 0
                BYTE "monkey", 0, "dragon", 0, "iloveyou", 0, "sunshine", 0
                BYTE "master", 0, "login", 0, "princess", 0, "football", 0
                BYTE "baseball", 0, "shadow", 0, "superman", 0, "trustno1", 0
                BYTE "passw0rd", 0, "password1", 0, "password123", 0
                BYTE "qwerty123", 0, 0

wordBlob        BYTE "amber", 0, "anchor", 0, "breeze", 0, "bridge", 0
                BYTE "candle", 0, "canyon", 0, "cedar", 0, "cobalt", 0
                BYTE "comet", 0, "copper", 0, "dawn", 0, "delta", 0
                BYTE "ember", 0, "falcon", 0, "forest", 0, "galaxy", 0
                BYTE "harbor", 0, "island", 0, "jungle", 0, "lantern", 0
                BYTE "marble", 0, "meadow", 0, "nebula", 0, "orbit", 0
                BYTE "pepper", 0, "quartz", 0, "river", 0, "saffron", 0
                BYTE "summit", 0, "thunder", 0, "velvet", 0, "willow", 0

tailSyms        BYTE "!@#$%*", 0

userBlock       LABEL BYTE
userNames       BYTE MAX_USERS * (NAME_LEN + 1) dup(0)
userHash        DWORD MAX_USERS dup(0)
userSalt        DWORD MAX_USERS dup(0)
userUsed        DWORD MAX_USERS dup(0)
userFails       DWORD MAX_USERS dup(0)
userLocked      DWORD MAX_USERS dup(0)
userLogins      DWORD MAX_USERS dup(0)
userEnd         LABEL BYTE
USER_BYTES      EQU userEnd - userBlock

digitFreq       DWORD 10 dup(0)
ambiguousSet    BYTE "Il1O0o", 0