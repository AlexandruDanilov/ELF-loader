// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE
#define EI_CLASS	4		/* File class byte index */

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <elf.h>
#include <string.h>
#include <sys/random.h>

void *map_elf(const char *filename)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		perror("mmap");
		close(fd);
		exit(1);
	}

	return file;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
	// Contents of the ELF file are in the buffer: elf_contents[x] is the x-th byte of the ELF file.
	void *elf_contents = map_elf(filename);

	/**
	 * TODO: ELF Header Validation
	 * Validate ELF magic bytes - "Not a valid ELF file" + exit code 3 if invalid.
	 * Validate ELF class is 64-bit (ELFCLASS64) - "Not a 64-bit ELF" + exit code 4 if invalid.
	 */

	unsigned char elf_magic[4] = { 0x7f, 0x45, 0x4c, 0x46 }; // 0x7f E L F

	for (int i = 0; i < 4; i++) {
		if (((unsigned char *)elf_contents)[i] != elf_magic[i]) {
			fprintf(stderr, "Not a valid ELF file\n");
			exit(3);
		}
	}

	if (((unsigned char *)elf_contents)[EI_CLASS] != 2) { // 1 for 32-bit, 2 for 64-bit
		fprintf(stderr, "Not a 64-bit ELF\n");
		exit(4);
	}


	/**
	 * TODO: Load PT_LOAD segments
	 * For minimal syscall-only binaries.
	 * For each PT_LOAD segment:
	 * - Map the segments in memory. Permissions can be RWX for now.
	 */
	Elf64_Ehdr *elf_header = (Elf64_Ehdr *)elf_contents;
	Elf64_Phdr *program_header = (Elf64_Phdr *)(elf_contents + elf_header->e_phoff);

	uintptr_t load_base = 0;

	if (elf_header->e_type == ET_DYN)
		load_base = 0x160000000; // Random PIE base

		for (int i = 0; i < elf_header->e_phnum; i++) {
			if (program_header[i].p_type == PT_LOAD) {
				Elf64_Addr page_start;
				size_t page_offset;
				size_t map_size;

				if (elf_header->e_type == ET_DYN) {
					// PIE
					Elf64_Addr final_vaddr = load_base + program_header[i].p_vaddr;

					page_start = final_vaddr & -getpagesize();
					page_offset = final_vaddr - page_start;
				} else {
					// Non-PIE
					page_start = program_header[i].p_vaddr & -getpagesize();
					page_offset = program_header[i].p_vaddr - page_start;
				}

			map_size = program_header[i].p_memsz + page_offset;

			// Map segment memory in page
			void *mapped = mmap((void *)page_start, map_size, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);

			if (mapped == MAP_FAILED) {
				perror("mmap");
				exit(1);
			}

			// Copy from file to mapped memory
			memcpy((char *)mapped + page_offset, (char *)elf_contents + program_header[i].p_offset, program_header[i].p_filesz);
		}
	}

	/**
	 * TODO: Load Memory Regions with Correct Permissions
	 * For each PT_LOAD segment:
	 *	- Set memory permissions according to program header p_flags (PF_R, PF_W, PF_X).
	 *	- Use mprotect() or map with the correct permissions directly using mmap().
	 */
	for (int i = 0; i < elf_header->e_phnum; i++) {
		if (program_header[i].p_type == PT_LOAD) {
			Elf64_Addr page_start;
			size_t page_offset;
			size_t map_size;

			if (elf_header->e_type == ET_DYN) {
				// PIE
				Elf64_Addr final_vaddr = load_base + program_header[i].p_vaddr;

				page_start = final_vaddr & -getpagesize();
				page_offset = final_vaddr - page_start;
			} else {
				// Non-PIE
				page_start = program_header[i].p_vaddr & -getpagesize();
				page_offset = program_header[i].p_vaddr - page_start;
			}

			map_size = program_header[i].p_memsz + page_offset;

			// Determine protection flags
			int prot = 0;

			if (program_header[i].p_flags & PF_R)
				prot |= PROT_READ;
			if (program_header[i].p_flags & PF_W)
				prot |= PROT_WRITE;
			if (program_header[i].p_flags & PF_X)
				prot |= PROT_EXEC;

			// Set correctv prot
			if (mprotect((void *)page_start, map_size, prot) < 0) {
				perror("mprotect");
				exit(1);
			}
		}
	}

	/**
	 * TODO: Support Static Non-PIE Binaries with libc
	 * Must set up a valid process stack, including:
	 *	- argc, argv, envp
	 *	- auxv vector (with entries like AT_PHDR, AT_PHENT, AT_PHNUM, etc.)
	 * Note: Beware of the AT_RANDOM, AT_PHDR entries, the application will crash if you do not set them up properly.
	 */
	void *sp = NULL;
	size_t stack_size = 16 * 1024 * 1024; // 16 MB
	void *stack = mmap(NULL, stack_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);

	if (stack == MAP_FAILED) {
		perror("stack mmap failed");
		exit(1);
	}

	// Alloc stack in the middle of mmapped region (8 MB) so that the random shift down won't go out of bounds
	uintptr_t stack_top  = (uintptr_t)stack + stack_size;
	uintptr_t stack_bottom = stack_top - 8 * 1024 * 1024;

	sp = (void *)stack_bottom;

	// Argc
	*(long *)stack_bottom = argc;
	stack_bottom += sizeof(long);

	// Argv
	char **argv_ptrs = (char **)stack_bottom;

	for (int i = 0; i < argc; i++)
		argv_ptrs[i] = NULL;

	argv_ptrs[argc] = NULL;
	stack_bottom += (argc + 1) * sizeof(char *);

	size_t argv_string_size = 0;

	for (int i = 0; i < argc; i++)
		argv_string_size += strlen(argv[i]) + 1;

	void *string_area_argv = mmap(NULL, argv_string_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (string_area_argv == MAP_FAILED) {
		perror("string area mmap failed");
		exit(1);
	}

	for (int i = 0; i < argc; i++) {
		size_t len = strlen(argv[i]) + 1;

		memcpy(string_area_argv, argv[i], len);
		argv_ptrs[i] = string_area_argv;
		string_area_argv += len;
	}

	// Envp
	int envc = 0;

	while (envp[envc] != NULL)
		envc++;

	char **envp_ptrs = (char **)stack_bottom;

	for (int i = 0; i < envc; i++)
		envp_ptrs[i] = NULL;

	envp_ptrs[envc] = NULL;
	stack_bottom += (envc + 1) * sizeof(char *);

	size_t envp_string_size = 0;

	for (int i = 0; i < envc; i++)
		envp_string_size += strlen(envp[i]) + 1;

	void *string_area_envp = mmap(NULL, envp_string_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (string_area_envp == MAP_FAILED) {
		perror("string area env mmap failed");
		exit(1);
	}

	for (int i = 0; i < envc; i++) {
		size_t len = strlen(envp[i]) + 1;

		memcpy(string_area_envp, envp[i], len);
		envp_ptrs[i] = string_area_envp;
		string_area_envp += len;
	}

	// Auxv
	uintptr_t at_random_addr = stack_top - 16; // 16 bytes for AT_RANDOM
	Elf64_auxv_t *auxv = (Elf64_auxv_t *)stack_bottom;

	auxv[0] = (Elf64_auxv_t){AT_PHDR, (Elf64_Addr)(elf_contents + elf_header->e_phoff)};
	auxv[1] = (Elf64_auxv_t){AT_PHENT, sizeof(Elf64_Phdr)};
	auxv[2] = (Elf64_auxv_t){AT_PHNUM, elf_header->e_phnum};
	auxv[3] = (Elf64_auxv_t){AT_PAGESZ, getpagesize()};
	auxv[4] = (Elf64_auxv_t){AT_RANDOM, at_random_addr};
	auxv[5] = (Elf64_auxv_t){AT_NULL, 0};
	stack_bottom += 6 * sizeof(Elf64_auxv_t);

	// Set AT_RANDOM
	unsigned char random_bytes[16];

	getrandom(random_bytes, sizeof(random_bytes), 0);
	memcpy((void *)at_random_addr, random_bytes, 16);

	/**
	 * TODO: Support Static PIE Executables
	 * Map PT_LOAD segments at a random load base.
	 * Adjust virtual addresses of segments and entry point by load_base.
	 * Stack setup (argc, argv, envp, auxv) same as above.
	 */

	if (elf_header->e_type == ET_DYN) {
		Elf64_auxv_t *auxv_start = (Elf64_auxv_t *)(stack_bottom - 6 * sizeof(Elf64_auxv_t));

		for (Elf64_auxv_t *auxv = auxv_start; auxv->a_type != AT_NULL; auxv++) {
			if (auxv->a_type == AT_PHDR) {
				auxv->a_un.a_val = load_base + elf_header->e_phoff;
				break;
			}
		}
	}


	// TODO: Set the entry point and the stack pointer
	void (*entry)() = (void (*)())(load_base + elf_header->e_entry);

	// Transfer control
	__asm__ __volatile__(
			"mov %0, %%rsp\n"
			"xor %%rbp, %%rbp\n"
			"jmp *%1\n"
			:
			: "r"(sp), "r"(entry)
			: "memory"
			);
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
