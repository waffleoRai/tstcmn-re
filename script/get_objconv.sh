#!/bin/bash

DOWNLOAD_URL="https://www.agner.org/optimize/objconv.zip"

TEMP_DIR="./temp"
OUTPUT_ZIP="${TEMP_DIR}/objconv.zip"
OBJCONV_DIR="./objconv"

if [ ! -d ${TEMP_DIR} ]; then
	mkdir ${TEMP_DIR}
	chmod 2770 ${TEMP_DIR}
fi

if [ ! -d ${OBJCONV_DIR} ]; then
	mkdir ${OBJCONV_DIR}
	chmod 2770 ${OBJCONV_DIR}
fi

curl -o "${OUTPUT_ZIP}" "${DOWNLOAD_URL}"
unzip "${OUTPUT_ZIP}" -d "${OBJCONV_DIR}"
rm "${OUTPUT_ZIP}"

SOURCE_ZIP="${OBJCONV_DIR}/source.zip"
SOURCE_DIR="${OBJCONV_DIR}/src"

if [ ! -d ${SOURCE_DIR} ]; then
	mkdir ${SOURCE_DIR}
	chmod 2770 ${SOURCE_DIR}
fi

unzip "${SOURCE_ZIP}" -d "${SOURCE_DIR}"
rm "${SOURCE_ZIP}"

MY_DIR=$(pwd)
cd "${SOURCE_DIR}"
BUILD_SCRIPT="./build.sh"
chmod 770 "${BUILD_SCRIPT}"
bash "${BUILD_SCRIPT}"

TARGET_PATH="${OBJCONV_DIR}/objconv"
cd "${MY_DIR}"
mv "${SOURCE_DIR}/objconv" "${TARGET_PATH}"
chmod 770 "${TARGET_PATH}"