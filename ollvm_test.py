import capstone.arm64_const
import miasm.arch.aarch64.sem
import miasm.arch.aarch64.arch
from miasm.analysis.binary import Container
from miasm.analysis.machine import Machine
from miasm.core.utils import *
from miasm.arch.aarch64.sem import mnemo_func
from miasm.expression.expression import ExprMem, ExprId, ExprInt, ExprLoc,ExprAssign, ExprAff, ExprCompose, ExprOp, ExprCond
from miasm.ir import ir
from miasm.ir.symbexec import SymbolicExecutionEngine
from miasm.core.locationdb import LocationDB
from elftools.elf.elffile import ELFFile
import capstone
import copy
import keystone
import itertools
import time
import pickle
import os

#要分析so的路径
g_so_path = ""
g_code_buffer = None
g_out_file = ""
g_stack_chk_fail = 0x558330

CS = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
CS.detail = True
KS = keystone.Ks(keystone.KS_ARCH_ARM64, keystone.KS_MODE_LITTLE_ENDIAN)

cc_mapping = {
    capstone.arm64.ARM64_CC_EQ: "EQ",
    capstone.arm64.ARM64_CC_NE: "NE",
    capstone.arm64.ARM64_CC_HS: "HS",
    capstone.arm64.ARM64_CC_LO: "LO",
    capstone.arm64.ARM64_CC_MI: "MI",
    capstone.arm64.ARM64_CC_PL: "PL",
    capstone.arm64.ARM64_CC_VS: "VS",
    capstone.arm64.ARM64_CC_VC: "VC",
    capstone.arm64.ARM64_CC_HI: "HI",
    capstone.arm64.ARM64_CC_LS: "LS",
    capstone.arm64.ARM64_CC_GE: "GE",
    capstone.arm64.ARM64_CC_LT: "LT",
    capstone.arm64.ARM64_CC_GT: "GT",
    capstone.arm64.ARM64_CC_LE: "LE",
    capstone.arm64.ARM64_CC_AL: "AL",
    capstone.arm64.ARM64_CC_NV: "NV",
}

#看BR上面有哪些分支指令,动态修改这个:
cond_ins_map = {
    capstone.arm64.ARM64_INS_CINC,
    capstone.arm64.ARM64_INS_CSINC,
    capstone.arm64.ARM64_INS_CSEL,
    capstone.arm64.ARM64_INS_CSET,
}

branch_ins_map = {
    capstone.arm64.ARM64_INS_CBZ,
    capstone.arm64.ARM64_INS_CBNZ,
    capstone.arm64.ARM64_INS_TBZ,
}

def get_neg_cc_reg(cc_reg):
    '''取反cc_reg'''
    neg_mapping = {
        "EQ" : "NE",
        "HS" : "LO",
        "MI" : "PL",
        "VS" : "VC",
        "HI" : "LS",
        "GE" : "LT",
        "GT" : "LE",
        "AL" : "NV",
    }
    if cc_reg in neg_mapping:
        return neg_mapping[cc_reg]
    for key, value in neg_mapping.items():
        if cc_reg == value:
            return key
    return ""

def make_cc_reg_symbol(sym_engine:SymbolicExecutionEngine,cond_ins:capstone.CsInsn,cond:bool):
    if cond_ins.id == capstone.arm64.ARM64_INS_CSET:
        if cond == True:
            return ExprInt(1,64)
        else:
            return ExprInt(0,64)
    srcReg = ""
    if cond_ins.id == capstone.arm64.ARM64_INS_CSEL:
        if cond == True:
            srcReg = get_extend_reg_name(cond_ins.operands[1].reg)
        else:
            srcReg = get_extend_reg_name(cond_ins.operands[2].reg)
        if srcReg == "XZR" or srcReg == 'WZR':
            return ExprInt(0,64)
        return sym_engine.eval_expr(ExprId(srcReg,64))
    elif cond_ins.id == capstone.arm64.ARM64_INS_CINC:
        srcReg = get_extend_reg_name(cond_ins.operands[1].reg)
        if cond == True:
            return ExprOp('+',sym_engine.eval_expr(ExprId(srcReg,64)),ExprInt(1,64))
        else:
            return sym_engine.eval_expr(ExprId(srcReg,64))
    elif cond_ins.id == capstone.arm64.ARM64_INS_CSINC:
        if cond == True:
            srcReg = get_extend_reg_name(cond_ins.operands[1].reg)
            return sym_engine.eval_expr(ExprId(srcReg,64))
        else:
            srcReg = get_extend_reg_name(cond_ins.operands[2].reg)
            if srcReg == "XZR" or srcReg == 'WZR':
                return ExprInt(1,64)
            return ExprOp('+',sym_engine.eval_expr(ExprId(srcReg,64)),ExprInt(1,64))
    else:
        raise Exception("111")


class LinkInfo:
    def __init__(self) -> None:
        #链接到的基本块地址
        self.link_addr = 0x0
        self.cc_reg = ""
        #1表示真条件,2表示假条件
        self.cond = 0
    def __eq__(self, other):
        if self.link_addr != other.link_addr:
            return False
        if self.cc_reg != other.cc_reg:
            return False
        if self.cond != other.cond:
            return False
        return True
    def __hash__(self):
        return hash((self.link_addr,self.cc_reg,self.cond))
    
def diasm(dis_addr) -> capstone.CsInsn:
    code = g_code_buffer[dis_addr:dis_addr + 16]
    return next(CS.disasm(code, dis_addr,1))

def save_empty_asm(from_addr):
    encoding = [0x0,0x0,0x0,0x0]
    binary_text = ''.join(['\\x{:02X}'.format(byte) for byte in encoding])
    write_str = "idaapi.patch_bytes(" + hex(from_addr)
    write_str = write_str + ",b'" + binary_text + "')\n"
    g_out_file.write(write_str)
    g_out_file.flush()

def save_patch_asm(from_addr,asm_str):
    encoding, count = KS.asm(asm_str, from_addr)
    binary_text = ''.join(['\\x{:02X}'.format(byte) for byte in encoding])
    write_str = "idaapi.patch_bytes(" + hex(from_addr)
    write_str = write_str + ",b'" + binary_text + "')\n"
    g_out_file.write(write_str)
    #g_out_file.write(hex(from_addr) + "," + asm_str + "," + hex_text + "\n")
    g_out_file.flush()

def handle_jcc_patch(from_addr:int,src1:LinkInfo,src2:LinkInfo):

    if from_addr == 0xe8564:
        debug = 0x0

    if src1.cond == 1:
        true_src = src1
        false_src = src2
    else:
        true_src = src2
        false_src = src1
    
    if false_src.link_addr - from_addr == 0x4:
        save_patch_asm(from_addr, "B" + true_src.cc_reg + " " + hex(true_src.link_addr))
        return
    if true_src.link_addr - from_addr == 0x4:
        save_patch_asm(from_addr, "B" + get_neg_cc_reg(false_src.cc_reg) + " " + hex(false_src.link_addr))
        return
    
    g_out_file.write("\n")
    g_out_file.write("#Start-------------------\n")
    #要移动的指令
    mov_ins = []
    cc_reg = true_src.cc_reg
    start_patch = 0x0
    #向上遍历CSEL指令
    dis_addr = from_addr
    while True:
        eInstruction = diasm(dis_addr)
        #最后一条指令不管
        if eInstruction.address == from_addr:
            dis_addr = dis_addr - 0x4
            continue
        if eInstruction.id == capstone.arm64.ARM64_INS_CSEL or eInstruction.id == capstone.arm64.ARM64_INS_CSINC or eInstruction.id == capstone.arm64.ARM64_INS_CINC or eInstruction.id == capstone.arm64.ARM64_INS_CSET:
            start_patch = eInstruction.address
            break
        else:
            mov_ins.append(eInstruction)
            dis_addr = dis_addr - 0x4
    for eMovInstruction in mov_ins:
        strAsm = f"{eMovInstruction.mnemonic} {eMovInstruction.op_str}".strip()
        save_patch_asm(start_patch,strAsm)
        start_patch = start_patch + eMovInstruction.size
    save_patch_asm(start_patch, "B" + cc_reg + " " + hex(true_src.link_addr))
    save_patch_asm(start_patch + 0x4, "B " + hex(false_src.link_addr))
    g_out_file.write("#End-------------------\n\n")
    return 

class SymbolContext:
    def __init__(self) -> None:
        self.symbols_id = None
        self.symbols_mem = None
        pass

def ExtractSymbolContext(se_engine) -> SymbolContext:
    new_context = SymbolContext()
    new_context.symbols_id = se_engine.symbols.symbols_id.copy()
    new_context.symbols_mem = se_engine.symbols.symbols_mem.copy()
    return new_context

def get_cc_reg_name(cc):
    return cc_mapping[cc]

def get_extend_reg_name(reg_id):
    '''获取扩展寄存器名'''
    if reg_id == capstone.arm64.ARM64_REG_W30:
        return "LR"
    reg_name = CS.reg_name(reg_id)
    #将小写转换为大写
    if len(reg_name) >=2:
        if reg_name[0] == 'w' and reg_name[1].isdigit():
            reg_name = "X" + reg_name[1:]
        elif reg_name[0] == 'x' and reg_name[1].isdigit():
            reg_name = "X" + reg_name[1:]
    return reg_name.upper()

def get_bin(path):
    fp = open(path, 'rb')
    buffer = fp.read()
    fp.close()
    return buffer

def new_emtpy_instr(dis_addr):
    '''生成一个空的nop指令'''
    detail = diasm(dis_addr)
    if detail.size == 0x4:
        instr = miasm.arch.aarch64.arch.instruction_aarch64("NOP", "l", None)
        instr.l = detail.size
        instr.offset = dis_addr
        instr.b = b'\x1F\x20\x03\xD5'
        instr.additional_info = miasm.arch.aarch64.arch.additional_info()
        instr.args = []
        return instr
    return None


def my_tst(ir, instr, arg1, arg2):
    e = []
    arg2 = miasm.arch.aarch64.sem.extend_arg(arg1, arg2)
    res = arg1 & arg2
    e += [ExprAssign(miasm.arch.aarch64.sem.zf, ExprOp('FLAG_EQ_AND', arg1, arg2))]
    e += miasm.arch.aarch64.sem.update_flag_nf(res)
    e += [ExprAssign(miasm.arch.aarch64.sem.cf,ExprInt(0,1))]
    e += [ExprAssign(miasm.arch.aarch64.sem.of,ExprInt(0,1))]
    return e, []

@miasm.arch.aarch64.sem.sbuild.parse
def my_udiv(arg1, arg2, arg3):
    arg1 = ExprOp('udiv', arg2, arg3)

#更新miasm不支持的命令
def UpdateInstructionIR():
    mnemo_func['fcmp'] = miasm.arch.aarch64.sem.cmp
    mnemo_func['tst'] = my_tst
    mnemo_func["udiv"] = my_udiv
    mnemo_func["sdiv"] = my_udiv

class UserBlock:
    '''用户自定义基本块'''
    def __init__(self) -> None:
        self.ins_list : list[capstone.CsInsn] = []
        pass
    def endInstruction(self) -> capstone.CsInsn:
        '''最后一条指令'''
        return self.ins_list[len(self.ins_list) - 1]

class ExploreTask:
    def __init__(self) -> None:
        #探索起始地址
        self.start_addr = 0x0
        #符号环境
        self.sym_context : SymbolContext = None
        #累计分支条件,用于避免循环分支
        #key表示发生分支条件的地址,value表示当前路径积累的分支,1表示积累了真条件,2表示积累了假条件,3表示积累了全部条件
        self.condition_map : dict[int,int] = {}
        self.cc_reg = ""
        #1是真条件,2是假条件
        self.cond = 0
        #跳过条件判断
        self.skip_cond = False
        return

def read_data_section_size(elf_path, seg_name):
    with open(elf_path, 'rb') as file:
        elffile = ELFFile(file)
        # 获取.data段
        data_section = elffile.get_section_by_name(seg_name)
        # 检查是否存在.data段
        if not data_section:
            print("The file does not have a .data section.")
            return None
        return data_section.header.sh_addr,data_section.data_size
    
def read_data_section(elf_path, seg_name):
    with open(elf_path, 'rb') as file:
        elffile = ELFFile(file)
        # 获取.data段
        data_section = elffile.get_section_by_name(seg_name)
        # 检查是否存在.data段
        if not data_section:
            print("The file does not have a .data section.")
            return None
        # 读取.data段数据
        data = data_section.data()
        return data, data_section.header.sh_addr

def fill_mem(sb, offset, data):
    data = list(data)
    for i in range(len(data)):
        sb.symbols[ExprMem(ExprInt(offset + i, 64), 8)] = ExprInt(data[i], 8)


class ollvmDeobfEngine():
    def init_machine(self,machine):
        text_start, text_size = read_data_section_size(g_so_path, '.text')
        self.text_start = text_start
        self.text_end = text_start + text_size
        machine_path = "symbolic_engine.pkl"
        if os.path.exists(machine_path) == False:
            with open("libtersafe_7.7.022.28298.so_data.bin", 'rb') as f:
                data_bin = f.read()
                fill_mem(machine, 0x56AF00, data_bin)
            with open("symbolic_engine.pkl", "wb") as f:
                pickle.dump(machine.symbols, f)
            return
        else:
            with open(machine_path, "rb") as f:
                machine.symbols = pickle.load(f)
        return
    
    def __init__(self) -> None:
        self.machine = Machine('aarch64l')
        self.loc_db = LocationDB()
        self.c = Container.from_string(g_code_buffer, self.loc_db)
        self.mdis = self.machine.dis_engine(self.c.bin_stream, loc_db=self.loc_db)
        self.lifter = self.machine.lifter_model_call(self.loc_db)
        self.se_engine : SymbolicExecutionEngine = SymbolicExecutionEngine(self.lifter)
        self.init_machine(self.se_engine)
        #分析任务队列
        self.AnaTask : list[ExploreTask] = []
        #已探索路径
        self.ExpVisited : dict[int,set[str]] = {}
        #块链接
        self.link_list: dict[int,set[LinkInfo]] = {}
        #收集的垃圾块
        self.junk_blocks : dict[int,bool] = {}
        #收集的标签
        self.label_list : set[int] = set()
        #用于对抗路径爆炸,记录已经探索过的分支
        self.explore_branch : dict[int,int] = {}
        return

    def new_inst_ircfg(self,dis_addr) -> tuple[ir.IRCFG,bool]:
        '''将一条指令转换成ircfg'''
        isCallIns = False
        retcfg = self.lifter.new_ircfg()
        try:
            tmpIR = self.mdis.dis_instr(dis_addr)
            if tmpIR.name == 'BL':
                isCallIns = True
            self.lifter.add_instr_to_ircfg(tmpIR, retcfg)
        except Exception as e:
            print("不支持的指令:" + hex(dis_addr))
            tmpIR = new_emtpy_instr(dis_addr)
            self.lifter.add_instr_to_ircfg(tmpIR,retcfg)
        return retcfg,isCallIns

    def copy_explore_task(self,cur_task:ExploreTask,start_addr):
        newTask = ExploreTask()
        newTask.condition_map = cur_task.condition_map
        newTask.sym_context = ExtractSymbolContext(self.se_engine)
        newTask.start_addr = start_addr
        newTask.cc_reg = cur_task.cc_reg
        newTask.cond = cur_task.cond
        self.AnaTask.append(newTask)
        return

    def handle_normal_branch(self,cur_ins:capstone.CsInsn,cur_task:ExploreTask):

        expCount = self.explore_branch.setdefault(cur_ins.address,0x0)
        if expCount > 50:
            return
        self.explore_branch[cur_ins.address] = expCount + 1

        newTask1 = ExploreTask()
        newTask1.condition_map = copy.deepcopy(cur_task.condition_map)
        newTask1.condition_map[cur_ins.address] = newTask1.condition_map.setdefault(cur_ins.address,0) or 1
        newTask1.sym_context = ExtractSymbolContext(self.se_engine)
        newTask1.start_addr = cur_ins.operands[0].imm
        newTask1.cc_reg = cur_task.cc_reg
        newTask1.cond = cur_task.cond
        newTask1.skip_cond = True
        self.AnaTask.append(newTask1)
        
        newTask2 = ExploreTask()
        newTask2.condition_map = copy.deepcopy(cur_task.condition_map)
        newTask2.condition_map[cur_ins.address] = newTask2.condition_map.setdefault(cur_ins.address,0) or 2
        newTask2.sym_context = ExtractSymbolContext(self.se_engine)
        newTask2.start_addr = cur_ins.address + cur_ins.size
        newTask2.cc_reg = cur_task.cc_reg
        newTask2.cond = cur_task.cond
        newTask2.skip_cond = True

        self.AnaTask.append(newTask2)
        return

    def handle_normal_cbz(self,cur_ins:capstone.CsInsn,cur_task:ExploreTask):

        expCount = self.explore_branch.setdefault(cur_ins.address,0x0)
        if expCount > 50:
            return
        self.explore_branch[cur_ins.address] = expCount + 1

        next_addr = cur_ins.operands[1].imm
        if cur_ins.id == capstone.arm64.ARM64_INS_CBNZ:
            next_addr = cur_ins.operands[1].imm
        elif cur_ins.id == capstone.arm64.ARM64_INS_TBZ:
            next_addr = cur_ins.operands[2].imm

        newTask1 = ExploreTask()
        newTask1.condition_map = copy.deepcopy(cur_task.condition_map)
        newTask1.condition_map[cur_ins.address] = newTask1.condition_map.setdefault(cur_ins.address,0) or 1
        newTask1.sym_context = ExtractSymbolContext(self.se_engine)
        newTask1.start_addr = next_addr
        newTask1.cc_reg = cur_task.cc_reg
        newTask1.cond = cur_task.cond
        newTask1.skip_cond = True
        self.AnaTask.append(newTask1)
        
        newTask2 = ExploreTask()
        newTask2.condition_map = copy.deepcopy(cur_task.condition_map)
        newTask2.condition_map[cur_ins.address] = newTask2.condition_map.setdefault(cur_ins.address,0) or 2
        newTask2.sym_context = ExtractSymbolContext(self.se_engine)
        newTask2.start_addr = cur_ins.address + cur_ins.size
        newTask2.cc_reg = cur_task.cc_reg
        newTask2.cond = cur_task.cond
        newTask2.skip_cond = True
        self.AnaTask.append(newTask2)
        return

    def handle_cond_branch(self,cur_ins:capstone.CsInsn,cur_task:ExploreTask):
        '''分析条件分支'''

        #禁止太多重复性分支
        expCount = self.explore_branch.setdefault(cur_ins.address,0x0)
        if expCount > 5:
            return True
        
        self.explore_branch[cur_ins.address] = expCount + 1
        cc_reg = get_cc_reg_name(cur_ins.cc)
        dst_reg = get_extend_reg_name(cur_ins.operands[0].reg)

        newTask1 = ExploreTask()
        newTask1.condition_map = copy.deepcopy(cur_task.condition_map)
        newTask1.condition_map[cur_ins.address] = newTask1.condition_map.setdefault(cur_ins.address,0) or 1
        newTask1.sym_context = ExtractSymbolContext(self.se_engine)
        newTask1.start_addr = cur_ins.address  + cur_ins.size
        const_symbol = make_cc_reg_symbol(self.se_engine,cur_ins,True)
        if type(const_symbol) != ExprInt:
            if cur_ins.address == 0x30CF08:
                const_symbol = ExprInt(0x2,64)
            debug = 0x0
        newTask1.sym_context.symbols_id[ExprId(dst_reg,64)] = const_symbol
        newTask1.cc_reg = cc_reg
        newTask1.cond = 1
        self.AnaTask.append(newTask1)

        newTask2 = ExploreTask()
        newTask2.condition_map = copy.deepcopy(cur_task.condition_map)
        newTask2.condition_map[cur_ins.address] = newTask2.condition_map.setdefault(cur_ins.address,0) or 2
        newTask2.sym_context = ExtractSymbolContext(self.se_engine)
        newTask2.start_addr = cur_ins.address  + cur_ins.size
        const_symbol = make_cc_reg_symbol(self.se_engine,cur_ins,False)
        if type(const_symbol) != ExprInt:
            debug = 0x0
        newTask2.sym_context.symbols_id[ExprId(dst_reg,64)] = const_symbol
        newTask2.cc_reg = cc_reg
        newTask2.cond = 2
        self.AnaTask.append(newTask2)
        return True

    def sym_exec_instruction(self,sym_engine:SymbolicExecutionEngine,ins_addr):
        '''符号执行一条指令'''
        #BL指令会破坏SP符号,导致无法计算出正确的分支,需要根据情况选择是否忽视
        ircfg,isCallIns = self.new_inst_ircfg(ins_addr)
        backupSP = None
        if isCallIns:
            backupSP = self.se_engine.symbols.symbols_id[ExprId("SP",64)]
        self.se_engine.run_at(ircfg, ins_addr)
        if backupSP is not None:
            sym_engine.symbols.symbols_id[ExprId("SP",64)] = backupSP
        return

    def explore_path(self,cur_task:ExploreTask):
        #初始化环境
        if cur_task.sym_context is not None:
            self.se_engine.symbols.symbols_id = cur_task.sym_context.symbols_id
            self.se_engine.symbols.symbols_mem = cur_task.sym_context.symbols_mem
        cur_exp_addr = cur_task.start_addr
        maxCount = 0
        print("分析基本块: " + hex(cur_exp_addr))
        if cur_exp_addr == 0x16B36C:
            debug = 0x0
        while True:
            maxCount = maxCount + 1
            #死循环
            if maxCount >= 2000:
                return
            tmpIns = diasm(cur_exp_addr)
            if tmpIns.id == capstone.arm64.ARM64_INS_RET:
                return
            if tmpIns.id in branch_ins_map:
                self.handle_normal_cbz(tmpIns,cur_task)
                return
            elif tmpIns.id == capstone.arm64.ARM64_INS_B and tmpIns.cc in cc_mapping.keys():
                self.handle_normal_branch(tmpIns,cur_task)
                return
            if tmpIns.id in cond_ins_map:
                self.handle_cond_branch(tmpIns,cur_task)
                return
            if tmpIns.id == capstone.arm64.ARM64_INS_BL and tmpIns.operands[0].imm == g_stack_chk_fail:
                #遇到栈保护调用,直接返回
                return
            self.sym_exec_instruction(self.se_engine,tmpIns.address)
            symbolic_pc = self.se_engine.eval_expr(ExprId("IRDst", 64))
            if type(symbolic_pc) != ExprInt:
                #在算不出虚假分支和真实分支的情况下,保底路径探索方案
                if symbolic_pc.is_cond():
                    symbolic_s1 = self.se_engine.eval_expr(symbolic_pc.src1)
                    symbolic_s2 = self.se_engine.eval_expr(symbolic_pc.src2)
                    self.copy_explore_task(cur_task,symbolic_s1.arg)
                    self.copy_explore_task(cur_task,symbolic_s2.arg)
                    return
                print("遇到无法计算的分支" + hex(cur_exp_addr))
                return
            next_pc = symbolic_pc.arg
            if tmpIns.id == capstone.arm64.ARM64_INS_BR:
                tmpLink = LinkInfo()
                tmpLink.link_addr = next_pc
                tmpLink.cc_reg = cur_task.cc_reg
                tmpLink.cond = cur_task.cond
                self.link_list.setdefault(cur_exp_addr, set()).add(tmpLink)
                #print("链接基本块: " + hex(cur_exp_addr) + " -> " + hex(cur_exp_addr))
            cur_exp_addr = next_pc
            if cur_exp_addr == 0x0:
                return
            # if cur_exp_addr >= 0xE71B4:
            #     return
        return

    def pick_link_info(self,edgeList:set[LinkInfo]) -> tuple[LinkInfo,LinkInfo,int]:
        #先找分支
        for combo in itertools.combinations(edgeList, 2):
            if combo[0].link_addr == combo[1].link_addr:
                continue
            if combo[0].cc_reg == combo[1].cc_reg and combo[0].cond != combo[1].cond:
                return combo[0],combo[1],2
        #判断是不是全都链接相同
        all_links = {obj.link_addr for obj in edgeList}
        if len(all_links) == 1:
            return next(iter(edgeList)),None,1
        return None,None,0
    
    def patch_jmp_link(self,from_addr,linkInfo:LinkInfo):
        if from_addr == 0xe8388:
            debug = 0x0
        end_ins = diasm(from_addr)
        if end_ins.id == capstone.arm64.ARM64_INS_B:
            save_patch_asm(from_addr,"B " + hex(linkInfo.link_addr))
            return
        if end_ins.id == capstone.arm64.ARM64_INS_BR:
            save_patch_asm(from_addr,"B " + hex(linkInfo.link_addr))
            return
        #刚刚好
        if linkInfo.link_addr - from_addr == 0x4:
            return
        save_patch_asm(from_addr + end_ins.size,"B " + hex(linkInfo.link_addr))
        return
    

    def go_ollvm(self,start_addr):
        self.start_addr = start_addr

        beginTask = ExploreTask()
        beginTask.start_addr = start_addr
        self.AnaTask.append(beginTask)

        while True:
            if len(self.AnaTask) == 0:
                break
            cur_task = self.AnaTask.pop(0)
            if cur_task.skip_cond == False:
                cond = str(cur_task.condition_map)
                if cur_task.start_addr in self.ExpVisited:
                    if cond in self.ExpVisited[cur_task.start_addr]:
                        continue
                self.ExpVisited.setdefault(cur_task.start_addr,set()).add(cond)
            self.explore_path(cur_task)

        #打印出真实流程图
        print("路径遍历完毕,开始生成补丁")

        g_out_file.write("\n\n")
        for from_addr,edgeList in self.link_list.items():
            linkIns = diasm(from_addr)
            if len(edgeList) == 0x1:
                continue
                raise Exception("不太可能的路径")
                linkInfo = next(iter(edgeList))
                self.patch_jmp_link(from_addr,linkInfo)
            elif len(edgeList) == 0x2:
                it = iter(edgeList)
                linkInfo1 = next(it)
                linkInfo2 = next(it)
                if linkInfo1.link_addr == linkInfo2.link_addr:
                    self.patch_jmp_link(from_addr,linkInfo1)
                    continue
                if linkInfo1.cc_reg != linkInfo2.cc_reg:
                    raise Exception("不同的条件")
                if linkInfo1.cond == 0 or linkInfo2.cond == 0 or linkInfo1.cond == linkInfo2.cond:
                    print("need patch error link")
                    continue
                handle_jcc_patch(from_addr,linkInfo1,linkInfo2)
            else: 
                linkInfo1,linkInfo2,linkCount = self.pick_link_info(edgeList)
                if linkCount == 1:
                    raise Exception("不太可能的路径")
                    self.patch_jmp_link(from_addr,linkInfo1)
                elif linkCount == 2:
                    handle_jcc_patch(from_addr,linkInfo1,linkInfo2)
                else:
                    raise Exception("处理不了的路径")
        return

if __name__ == '__main__':

    g_so_path = "./libtersafe_7.7.022.28298.so"
    g_code_buffer = get_bin(g_so_path)

    g_out_file = open("./patch.txt", "w")
    g_out_file.write("import idaapi\n\n")
    
    UpdateInstructionIR()
    start_time = time.time()
    coreEngine = ollvmDeobfEngine()
    funcStartAddr = 0x36FE70   
    coreEngine.go_ollvm(funcStartAddr)
    end_time = time.time()
    elapsed_time = end_time - start_time
    print(f"OLLVM引擎耗时: {elapsed_time} 秒")
