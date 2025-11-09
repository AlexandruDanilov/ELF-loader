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

	for (int i = 0; i < elf_header->e_phnum; i++) {
		if (program_header[i].p_type == PT_LOAD) {

			// Base page address setup, calculate offset and size
			Elf64_Addr page_start = program_header[i].p_vaddr & -getpagesize();
			size_t page_offset = program_header[i].p_vaddr - page_start;
			size_t map_size = program_header[i].p_memsz + page_offset;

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

			// Base page address setup, calculate offset and size
			Elf64_Addr page_start = program_header[i].p_vaddr & -getpagesize();
			size_t page_offset = program_header[i].p_vaddr - page_start;
			size_t map_size = program_header[i].p_memsz + page_offset;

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

	/**
	 * TODO: Support Static PIE Executables
	 * Map PT_LOAD segments at a random load base.
	 * Adjust virtual addresses of segments and entry point by load_base.
	 * Stack setup (argc, argv, envp, auxv) same as above.
	 */

	// TODO: Set the entry point and the stack pointer
	void (*entry)() = (void (*)())elf_header->e_entry;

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
