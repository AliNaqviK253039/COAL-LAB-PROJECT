.386

INCLUDE data.inc

.data

.code
INCLUDE util.inc
INCLUDE analyzer.inc
INCLUDE generator.inc
INCLUDE auth.inc

asmMain PROC C
    cld
    call SeedGenerator
    call AuthReset
mainLoop:
    mov eax, yellow + (blue * 16)    
    call SetTextColor
    call Clrscr                      
    mov dh, 3
    mov dl, 0
    call Gotoxy
    call ShowBanner
    COLOR Green                        ; red text for main menu items
    SAYLN "                         1. Analyze a password"
    SAYLN "                         2. Generate a password"
    SAYLN "                         3. Authentication"
    SAYLN "                         0. Exit"
    COLOR white                      
    SAY   "                         Choice: "
    INVOKE ReadNumber, 0, 3
    test eax, eax
    jz mainExit
    cmp eax, 2
    jb mainAnalyze
    je mainGenerate
    cmp eax, 3
    je mainAuth
mainAnalyze:
    call AnalyzerMenu
    jmp mainLoop
mainGenerate:
    call GeneratorMenu
    jmp mainLoop
mainAuth:
    call AuthMenu
    jmp mainLoop
mainExit:
    call Crlf
    COLOR white
    SAYLN "Goodbye."
    INVOKE ExitProcess, 0
asmMain ENDP
END