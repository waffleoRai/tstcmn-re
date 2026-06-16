#!/usr/bin/env python3

import argparse
import pathlib
import os
import gc

from pyutil.nasm_helper import *
from pyutil.segxmlparse import *

class SplitterState:
    def __init__(self):
        self.progInfo = ProgramSegmentInfo()
        self.symsByName = {}
        self.symsByAddr = {}
        self.symTypes = {}
        self.errorSyms = {}
        self.repl_map = {}

        self.asmInPath = None
        
        self.asmUnit = NasmUnit()

def readSymList(path, splState):
    if os.path.exists(path):
        with open(path, "r") as infile:
            for line in infile:
                line = line.strip()
                fields = line.split("\t")
                symname = fields[0]
                symaddr = int(fields[1], 16)
                symtype = "func"
                if len(fields) > 2:
                    symtype = fields[2]
                splState.symsByName[symname] = symaddr
                splState.symsByAddr[symaddr] = symname
                splState.symTypes[symaddr] = symtype
                
def readErrSymList(path, splState):
    if os.path.exists(path):
        with open(path, "r") as infile:
            for line in infile:
                line = line.strip()
                fields = line.split("\t")
                symname = fields[0]
                symaddr = int(fields[1], 16)
                splState.errorSyms[symname] = symaddr

def replaceErrSyms(splState):
    #Match target addresses tto symbol thatt SHOULD exist.
    #Create blocks that don't exist
    for esym in splState.errorSyms:
        eSymAddr = splState.errorSyms[esym]
        print("Working on " + esym)
        if eSymAddr in splState.asmUnit.symAddrMap:
            tblock = splState.asmUnit.symAddrMap[eSymAddr]
            if tblock.label in splState.repl_map:
                rlbl = splState.repl_map[tblock.label]
                splState.repl_map[esym] = rlbl
            else:
                splState.repl_map[esym] = tblock.label
        else:
            tblock = splState.asmUnit.newBlock(eSymAddr)
            if eSymAddr in splState.symsByAddr:
                rlbl = splState.symsByAddr[eSymAddr]
                splState.repl_map[esym] = rlbl
                splState.repl_map[tblock.label] = rlbl
            else:
                splState.repl_map[esym] = tblock.label


def main(args):
    print("Disassembly splitter initiated! Version 26.06.14.00")
    
    inpath = None
    outpath = None
    segspecsPath = None
    funcSymsPath = None
    datSymsPath = None
    badSymsPath = None
    
    if args.input:
        inpath = args.input
    if args.outdir:
        outpath = args.outdir
    if args.segspecs:
        segspecsPath = args.segspecs
    if args.funcsyms:
        funcSymsPath = args.funcsyms
    if args.datsyms:
        datSymsPath = args.datsyms
    if args.badsyms:
        badSymsPath = args.badsyms    
        
    print("Input:", inpath)
    print("Output Root:", outpath)
    print("Segment Specification XML:", segspecsPath)
    print("Function Symbol List:", funcSymsPath)
    print("Data Symbol List:", datSymsPath)
    if badSymsPath:
        print("Replacement Symbol List:", badSymsPath)
    
    mystate = SplitterState()
    
    print(getdtstr(), "Reading segment specs xml...")
    xmlDoc = ETree.parse(segspecsPath)
    treeRoot = xmlDoc.getroot()
    
    if treeRoot.tag != 'ProgramUnit':
        print(getdtstr(), "Root tag must be \"ProgramUnit\"! Exiting...")
        return
    mystate.progInfo.fromXmlNode(treeRoot)  
    
    del(treeRoot)
    del(xmlDoc)
    gc.collect()    
    
    print(getdtstr(), "Reading symbol tables...")
    if funcSymsPath is not None:
        readSymList(funcSymsPath, mystate)
    if datSymsPath is not None:
        readSymList(datSymsPath, mystate)
        
    print(getdtstr(), "Parsing input asm file...")
    mystate.asmInPath = inpath
    with open(mystate.asmInPath, "r") as infile: 
        mystate.asmUnit.readNasm(infile, True)
            
    print(getdtstr(), "Updating symbols...")
    mystate.repl_map = mapSymbolNameReplacements(mystate.asmUnit, mystate.symsByAddr)
    if badSymsPath:
        readErrSymList(badSymsPath, mystate)
        replaceErrSyms(mystate)
    replMapObj = replaceSymbolNames(mystate.asmUnit, mystate.repl_map, True)
    
    if replMapObj.problemStrings:
        badSymPath = os.path.join(outpath, "badsym.txt")
        with open(badSymPath, "w") as outHandle:
            for badSym in replMapObj.problemStrings:
                outHandle.write(badSym + "\n")
    
    print(getdtstr(), "Cleaning data symbols...")
    rewriteDataSymbols(mystate.asmUnit, mystate.symTypes)
    
    #Now, output into split files...
    print(getdtstr(), "Outputting split files...")
        
if __name__ == "__main__":
    # Args
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--input", help="Path to full module asm file to split")
    parser.add_argument("--outdir", help="Root directory to output split asm files")
    parser.add_argument("--segspecs", help="XML file specifying segment breakdown")
    parser.add_argument("--funcsyms", help="Table of function symbols and addresses as tsv")
    parser.add_argument("--datsyms", help="Table of data symbols and addresses as tsv")
    parser.add_argument("--badsyms", help="Table of objconv error symbols and actual target addresses")
    parser.add_argument("--help", "-h", "-?", action="help", help="Show this help message and exit.")
    args = parser.parse_args()
    main(args)