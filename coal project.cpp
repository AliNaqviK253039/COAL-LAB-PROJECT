#pragma runtime_checks("", off)
#pragma check_stack(off)
#pragma warning(disable : 4035)

extern "C" {
    //this is for generator module
    static const char UpperAll[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    static const char UpperSafe[] = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    static const char LowerAll[] = "abcdefghijklmnopqrstuvwxyz";
    static const char LowerSafe[] = "abcdefghijkmnpqrstuvwxyz";
    static const char DigitAll[] = "0123456789";
    static const char DigitSafe[] = "23456789";
    static const char SymbolAll[] = "!@#$%^&*()-_=+[]{};:,.?/~";
    static const char SymbolSafe[] = "!@#$%^&*-_=+?";

    static unsigned int g_state = 2463534242u;

    void __stdcall GenSeed(unsigned int seed)
    {
        __asm {
            mov eax, seed
            test eax, eax
            jnz seedOk
            mov eax, 0x9E3779B9
            seedOk:
            mov g_state, eax
        }
    }

    unsigned int __stdcall GenNext(unsigned int limit)
    {
        __asm {
            mov eax, g_state
            mov edx, eax
            shl edx, 13
            xor eax, edx
            mov edx, eax
            shr edx, 17
            xor eax, edx
            mov edx, eax
            shl edx, 5
            xor eax, edx
            mov g_state, eax
            mov ecx, limit
            test ecx, ecx
            jz nextDone
            xor edx, edx
            div ecx
            mov eax, edx
            nextDone :
        }
    }

    void __stdcall GenFillDigits(char* dest, unsigned int count)
    {
        __asm {
            mov edi, dest
            mov ebx, count
            fillLoop :
            test ebx, ebx
                jz fillDone
                push 10
                call GenNext
                add al, 0x30
                mov[edi], al
                inc edi
                dec ebx
                jmp fillLoop
                fillDone :
            mov byte ptr[edi], 0
        }
    }

    unsigned int __stdcall GenPoolSize(unsigned int flags)
    {
        unsigned int lens[4];
        unsigned int safe = (flags & 16u) != 0;
        lens[0] = safe ? sizeof(UpperSafe) - 1 : sizeof(UpperAll) - 1;
        lens[1] = safe ? sizeof(LowerSafe) - 1 : sizeof(LowerAll) - 1;
        lens[2] = safe ? sizeof(DigitSafe) - 1 : sizeof(DigitAll) - 1;
        lens[3] = safe ? sizeof(SymbolSafe) - 1 : sizeof(SymbolAll) - 1;
        __asm {
            xor eax, eax
            xor ecx, ecx
            poolLoop :
            cmp ecx, 4
                jae poolDone
                bt flags, ecx
                jnc poolNext
                add eax, lens[ecx * 4]
                poolNext :
                inc ecx
                jmp poolLoop
                poolDone :
        }
    }

    unsigned int __stdcall GenBuild(char* dest, unsigned int len, unsigned int flags)
    {
        const char* setTbl[4];
        unsigned int lens[4];
        char pool[160];
        unsigned int need = 0;
        unsigned int poolLen = 0;
        unsigned int startPos = 0;
        unsigned int safe = (flags & 16u) != 0;

        setTbl[0] = safe ? UpperSafe : UpperAll;
        setTbl[1] = safe ? LowerSafe : LowerAll;
        setTbl[2] = safe ? DigitSafe : DigitAll;
        setTbl[3] = safe ? SymbolSafe : SymbolAll;

        __asm {
            xor ebx, ebx
            classLoop :
            cmp ebx, 4
                jae classDone
                bt flags, ebx
                jnc nextClass
                inc need
                mov eax, poolLen
                mov startPos, eax
                mov esi, setTbl[ebx * 4]
                copyLoop:
            mov al, [esi]
                test al, al
                jz copyDone
                mov edx, poolLen
                mov pool[edx], al
                inc poolLen
                inc esi
                jmp copyLoop
                copyDone :
            mov eax, poolLen
                sub eax, startPos
                mov lens[ebx * 4], eax
                nextClass :
            inc ebx
                jmp classLoop
                classDone :
            mov eax, need
                test eax, eax
                jz failGen
                cmp len, eax
                jb failGen
                cmp len, 64
                ja failGen
                xor ebx, ebx
                xor edi, edi
                guardLoop :
            cmp ebx, 4
                jae guardDone
                bt flags, ebx
                jnc guardNext
                mov eax, lens[ebx * 4]
                push eax
                call GenNext
                mov ecx, setTbl[ebx * 4]
                mov al, [ecx + eax]
                mov edx, dest
                mov[edx + edi], al
                inc edi
                guardNext :
            inc ebx
                jmp guardLoop
                guardDone :
        fillLoop:
            cmp edi, len
                jae fillDone
                push poolLen
                call GenNext
                mov al, pool[eax]
                mov edx, dest
                mov[edx + edi], al
                inc edi
                jmp fillLoop
                fillDone :
            mov ebx, len
                dec ebx
                shuffleLoop :
            test ebx, ebx
                jz shuffleDone
                lea eax, [ebx + 1]
                push eax
                call GenNext
                mov edx, dest
                mov cl, [edx + ebx]
                mov ch, [edx + eax]
                mov[edx + ebx], ch
                mov[edx + eax], cl
                dec ebx
                jmp shuffleLoop
                shuffleDone :
            mov edx, dest
                mov ecx, len
                mov byte ptr[edx + ecx], 0
                mov eax, len
                jmp endGen
                failGen :
            xor eax, eax
                endGen :
        }
    }

}

extern "C" void asmMain(void);

int main()
{
    asmMain();
    return 0;
}