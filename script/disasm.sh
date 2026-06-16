#!/bin/bash

# Gather args ----------------------------

IS_WSL=""
SYNTYPE="nasm"

while getopts "w" OPTION; do
	case $OPTION in
		w)
			IS_WSL="true";;
		y)
			SYNTYPE="yasm";;
		\?)
			echo -e "Invalid argument found!"
			usage
			exit 1
	esac
done

# Run disassembly ----------------------------

OBJCONV_PATH="./objconv/objconv"

if [ -n "${IS_WSL}" ]; then
	OBJCONV_PATH="${OBJCONV_PATH}.exe"
fi

if [ ! -s ${OBJCONV_PATH} ]; then
	bash "./script/get_objconv.sh"
fi

ASM_DIR="./asm"
ASM_TARGET="./Sims3Common.dll"

if [ ! -d ${ASM_DIR} ]; then
	mkdir ${ASM_DIR}
	chmod 2770 ${ASM_DIR}
fi

ASM_RAW_DIR="./asm/_dump"
if [ ! -d ${ASM_RAW_DIR} ]; then
	mkdir ${ASM_RAW_DIR}
	chmod 2770 ${ASM_RAW_DIR}
fi

${OBJCONV_PATH} -df "${ASM_TARGET}" > "${ASM_RAW_DIR}/dll_header.out"
${OBJCONV_PATH} -dh "${ASM_TARGET}" > "${ASM_RAW_DIR}/sec_headers.out"
${OBJCONV_PATH} -ds "${ASM_TARGET}" > "${ASM_RAW_DIR}/sym_table.out"
${OBJCONV_PATH} -dr "${ASM_TARGET}" > "${ASM_RAW_DIR}/reloc_table.out"

${OBJCONV_PATH} -f${SYNTYPE} "${ASM_TARGET}" "${ASM_RAW_DIR}/full.asm"