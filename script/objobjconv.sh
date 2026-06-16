#!/bin/bash

OBJCONV_PATH="./objconv"
OBJ_DIR="${OBJCONV_PATH}/obj"
SRC_DIR="${OBJCONV_PATH}/src"

if [ ! -s ${OBJCONV_PATH} ]; then
	bash "./script/get_objconv.sh"
fi

if [ ! -d ${OBJ_DIR} ]; then
	mkdir ${OBJ_DIR}
	chmod 2770 ${OBJ_DIR}
fi

SRC_PATH="${SRC_DIR}/opcodes.cpp"
OBJ_PATH="${OBJ_DIR}/opcodes.o"

g++ -o "${OBJ_PATH}" -c "${SRC_PATH}"