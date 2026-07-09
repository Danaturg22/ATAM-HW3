#include <assert.h>
#include <elf.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/reg.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <syscall.h>
#include <unistd.h>

/*
 * Fork a child process and set it up for tracing.
 * Replaces the child's image with the target program.
 */
pid_t run_target(char* const argv[])
{
    pid_t pid = fork();
    if (pid > 0) {
        return pid;
    } else if (pid == 0) {
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0) {
            perror("ptrace");
            exit(1);
        }
        execv(argv[0], argv);
        exit(1);
    } else {
        perror("fork");
        exit(1);
    }
    return 0;
}

void* get_elf_content(const char* sym_name, const char* file_name)
{
    // Open ELF file for reading
    int elf_fd = open(file_name, O_RDONLY);
    if (elf_fd < 0) {
        perror("failed to open file");
        return NULL;
    }

    // Get file size
    struct stat elf_stats;
    int ret = fstat(elf_fd, &elf_stats);
    if (ret < 0) {
        perror("fstat failed");
        close(elf_fd);
        return NULL;
    }
    long file_size = elf_stats.st_size;

    // Allocate memory for the file content
    void* file_content = malloc(file_size);
    if (!file_content) {
        perror("malloc failed");
        close(elf_fd);
        return NULL;
    }

    // Read ELF file content into memory
    ret = read(elf_fd, file_content, file_size);
    if (ret < file_size) {
        perror("read failed or incomplete");
        free(file_content);
        close(elf_fd);
        return NULL;
    }
    close(elf_fd);

    return file_content;
}

unsigned long parse_elf(const char* target_sym, void* file_contents)
{
    Elf64_Ehdr* header = (Elf64_Ehdr*)file_contents;
    Elf64_Shdr* sections = (Elf64_Shdr*)((char*)file_contents+header->e_shoff);
    Elf64_Shdr* symHeader = NULL;
    Elf64_Sym* symTable = NULL;
    int strIdx = 0;
    for(int i=0; i<header->e_shnum; i++){
        if(sections[i].sh_type == SHT_SYMTAB){
            symHeader = &sections[i];
            strIdx = sections[i].sh_link; //strIdx now holds the index for the relevant strings for symTab
            break;
        }
    }
    symTable = (Elf64_Sym*)((char*) file_contents + symHeader->sh_offset); //getting the symbol table
    int entry_num = symHeader->sh_size / symHeader->sh_entsize;
    unsigned long address = 0;
    for(int i=0; i<entry_num; i++){
        char* curr_name = (char*)file_contents + symTable[i].st_name + sections[strIdx].sh_offset; //the ith name in the symbol table
        if (strcmp(curr_name, target_sym) == 0)
        {
          address = symTable[i].st_value;
          break;
        }
    }
    return address;
}


/*
 * Main debugger tracing loop.
 */
void run_tracer(pid_t child_pid, unsigned long addr, int nr_params)
{
    int wait_status;
    struct user_regs_struct regs;

    wait(&wait_status);

    // TODO: Implement tracing logic
    unsigned long data = ptrace(PTRACE_PEEKTEXT, child_pid, (void*)addr, NULL); //data contains the first instruction of the function
    unsigned long data_trap = (data & 0x00000000000000FF);
    if (data_trap == 0x55) //checking if the function starts with push rbp
    {
        printf("PRF:: This function starts by pushing rbp\n");
    }
    //putting a breakpoint instead of the first instruction
    data_trap = (data & 0xFFFFFFFFFFFFFF00) | 0xCC;
    ptrace(PTRACE_POKETEXT, child_pid, (void*)addr, data_trap);

    int call_counter = 1;
    int rec_counter = 0; //counter which will be used to understand if the program is in a recursion
    unsigned long ret_instruct = 0;
    unsigned long ret_addr = 0;
    unsigned long long initial_rsp = 0;

    while (WIFSTOPPED(wait_status))
    {
        //continuing the runnning of the program
        ptrace(PTRACE_CONT, child_pid, NULL, NULL);
        wait(&wait_status);

        //getting the user registers when getting to the breakpoint
        ptrace(PTRACE_GETREGS, child_pid, NULL, &regs);

        if (regs.rip - 1 == addr) //the child process stopped at the start of the function - means it's recursive
        {
            //restoring the original instruction that was overrided by the breakpoint
            ptrace(PTRACE_POKETEXT, child_pid, (void*)addr, (void*)data);
            regs.rip -= 1;
            ptrace(PTRACE_SETREGS, child_pid, NULL, &regs);

            //extracting the parameters to be printed
            unsigned long long params[6] = {regs.rdi, regs.rsi, regs.rdx, regs.rcx, regs.r8, regs.r9};

            //first time entering the recursion
            if (rec_counter == 0)
            {
                
                initial_rsp = regs.rsp;    //the first rsp val (before recursion)
                //getting the instruction and the address below the function call (the instruction at the return address of the function)
                ret_addr = ptrace(PTRACE_PEEKTEXT, child_pid, (void*)regs.rsp, NULL);
                ret_instruct = ptrace(PTRACE_PEEKTEXT, child_pid, (void*)ret_addr, NULL);
                //putting a breakpoint instead of the return address
                data_trap = (ret_instruct & 0xFFFFFFFFFFFFFF00) | 0xCC;
                ptrace(PTRACE_POKETEXT, child_pid, (void*)ret_addr, data_trap);

                printf("PRF:: run #%d called with (", call_counter);
                for (int i = 0; i < nr_params; i++)
                {
                    printf("%d", (int)params[i]);
                    if (i < nr_params-1)
                    {
                        printf(", ");
                    }
                }
                printf("):\n");
            } else
            {
                printf("PRF::     entered recursive call with (");
                for (int i = 0; i < nr_params; i++)
                {
                    printf("%d", (int)params[i]);
                    if (i < nr_params-1)
                    {
                        printf(", ");
                    }
                }
                printf(")\n");
            }
            rec_counter++;
            ptrace(PTRACE_SINGLESTEP, child_pid, NULL, NULL);
            wait(&wait_status);

            //putting back the breakpoint at the first instruction of the function
            data_trap = (data & 0xFFFFFFFFFFFFFF00) | 0xCC;
            ptrace(PTRACE_POKETEXT, child_pid, (void*)addr, (void*)data_trap);


        } else if (ret_addr == regs.rip - 1) //adding a breakpoint if we got to the breakpoint
        {
            //restoring the original instruction that was overrided by the breakpoint
            ptrace(PTRACE_POKETEXT, child_pid, (void*)ret_addr, ret_instruct);
            regs.rip -= 1;
            ptrace(PTRACE_SETREGS, child_pid, NULL, &regs);

            if(regs.rsp == initial_rsp + 8){
                rec_counter = 0;
                call_counter++;
                ret_addr = 0;
                printf("PRF::   call to function returned with %d\n", (int)regs.rax);
            }
            else{
                ptrace(PTRACE_SINGLESTEP, child_pid, NULL, NULL);
                wait(&wait_status);
                data_trap = (ret_instruct & 0xFFFFFFFFFFFFFF00) | 0xCC;
                ptrace(PTRACE_POKETEXT, child_pid, (void*)ret_addr, data_trap);
            }
            
        }
    }
}

int main(int argc, char* const argv[])
{
    if (argc < 4) {
        printf("usage: <sym_name> <number of input params> <elf_path> "
               "[optional input params for elf file]\n");
        return 0;
    }

    const char* sym_name  = argv[1];
    int nr_params         = strtol(argv[2], NULL, 10);
    const char* file_name = argv[3];

    // Put file content into memory for parsing
    void* file_content = get_elf_content(sym_name, file_name);

    // Find the symbol address
    unsigned long addr = parse_elf(sym_name, file_content);

    // Free the allocated memory
    free(file_content);

    if (addr == 0)
    {
        printf("PRF:: symbol not found\n");
        return 1;
    }
    printf("PRF:: symbol address is 0x%lX\n", addr);

    // Launch the target program
    pid_t child_pid = run_target(argv + 3);

    // Run the tracer
    run_tracer(child_pid, addr, nr_params);

    return 0;
}
