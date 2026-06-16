#!/usr/bin/env python3

import argparse
import pathlib
import os
import gc

from pyutil.coffhelper import *
from pyutil.elfhelper import *

def main(args):
    print("Window smasher initiated! Version 26.06.14.00")
    
    inpath = None
    instTblObjPath = None
    
    if args.input:
        inpath = args.input
    if args.itblobj:
        instTblObjPath = args.itblobj    
        
    print("Input:", inpath)
    
    if instTblObjPath is not None:
        print("Instruction Table Object:", instTblObjPath)
    
#    cobj = COFFObject()
#    cobj.readCOFFFile(inpath)
    
    if instTblObjPath is not None:
        eobj = ELFObject()
        eobj.readELFFile(instTblObjPath)
    
    print("HOLD DEBUG")

if __name__ == "__main__":
    # Args
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--input", help="Path to COFF/WinPE file to read")
    parser.add_argument("--itblobj", help="Path opcodes.o for interpreting binary instructions")
    parser.add_argument("--help", "-h", "-?", action="help", help="Show this help message and exit.")
    args = parser.parse_args()
    main(args)