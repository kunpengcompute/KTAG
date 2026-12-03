##############################################################
## @Company: 2024, Huawei Technologies Co., Ltd. All rights reserved.
## @Filename: Makefile
## @Usage: make help
## @Description: compile and run the testcases on arm or x86 platform
## @Options
## @History
## @Version: V1.0
## @Created: 2025.1.15
##############################################################

ARCH = $(shell uname -p | cut -c 1-3)
PWD := $(CURDIR)
ROOT_DIR := $(abspath $(CURDIR)/../..)
GTEST_DOWNLOAD_DIR = $(ROOT_DIR)/test/gtest-download
GOOGLE_TEST_DIR = $(ROOT_DIR)/test/googletest-release-1.8.0
KTAG_APPID_OBJ_DIR = $(ROOT_DIR)/build
KTAG_APPID_OUTPUT_DIR = $(ROOT_DIR)/output
ONNXRUNTIME_LIB_DIR := $(if $(ONNXRUNTIME_HOME),$(ONNXRUNTIME_HOME)/lib,$(ROOT_DIR)/util/onnxruntime-linux-aarch64-1.22.0/lib)
# Scope the dependency paths to source builds; keep installed/RPM test paths unchanged.
KTAG_BUILD_LIBRARY_PATH := $(KTAG_APPID_OUTPUT_DIR):$(KTAG_APPID_OUTPUT_DIR)/plugins:$(ONNXRUNTIME_LIB_DIR):/usr/local/lib64$(if $(LD_LIBRARY_PATH),:$(LD_LIBRARY_PATH))
FUZZ_SOURCE_DIR = $(ROOT_DIR)/test/fuzz
FUZZ_BUILD_DIR = $(FUZZ_SOURCE_DIR)/build
REDEF_FILE = $(PWD)/../common/include/*_redefine.h
PERF_TEST_CFG_FILE = $(PWD)/../common/perftest/perf_test.cfg
CMAKE_IN_FILE = $(ROOT_DIR)/config.cmake.in
NO_OMP_RESULT_FILE = no_omp_result.txt
OMP_RESULT_FILE = omp_result.txt
RPM = y
KTAG_APPID_INFO_VERSION = $(shell xmllint --xpath "//KTAG_APPID_INFO_VERSION/text()" ${ROOT_DIR}/dependence.xml)
KTAG_APPID_INFO_COMPONENT_NAME = $(shell xmllint --xpath "//KTAG_APPID_INFO_COMPONENT_NAME/text()" ${ROOT_DIR}/dependence.xml)
KTAG_APPID_INFO_SOFTWARE_NAME = $(shell xmllint --xpath "//KTAG_APPID_INFO_SOFTWARE_NAME/text()" ${ROOT_DIR}/dependence.xml)
KTAG_APPID_INFO_PRODUCT_VERSION = $(shell xmllint --xpath "//KTAG_APPID_INFO_PRODUCT_VERSION/text()" ${ROOT_DIR}/dependence.xml)

KTAG_APPID_C_TOOLCHAIN = $(shell xmllint --xpath "//KTAG_APPID_C_TOOLCHAIN/text()" ${ROOT_DIR}/dependence.xml)
export CC=${KTAG_APPID_C_TOOLCHAIN}

ifeq ($(start), )
	start = 1
endif

ifeq ($(end), )
	end = 10000
endif

step = $(shell expr \( $(end) - $(start) \) / 10)
line_num1 = $(shell cat $(PERF_TEST_CFG_FILE) | grep -n $(PERF_TEST_LEN) | awk -F":" '{print $$1}')
line_num2 = $(shell cat $(PERF_TEST_CFG_FILE) | grep -n $(PERF_TEST_NUM) | awk -F":" '{print $$1}')
test_len_old = $(shell cat $(PERF_TEST_CFG_FILE) | grep $(PERF_TEST_LEN) | awk -F" " '{print $$2}')
test_num_old = $(shell cat $(PERF_TEST_CFG_FILE) | grep $(PERF_TEST_NUM) | awk -F" " '{print $$2}')
loop_seq = $(shell seq $(start) $(step) $(end))

ifeq ($(func), )
	func = *
endif

ifeq ($(omp), y)
	WITH_OMP = -DBUILD_WITH_OMP=ON
else
	WITH_OMP = -DBUILD_WITH_OMP=OFF
endif

ifeq ($(cover), y)
	WITH_COVER = -DCMAKE_CXX_FLAGS="${CMAKE_CXX_FLAGS} -fprofile-arcs -ftest-coverage"
else
ifeq ($(cover), asan)
    WITH_ASAN = -DCMAKE_CXX_FLAGS="-fdump-rtl-expand -fsanitize=address -fprofile-arcs -ftest-coverage"
endif
endif

ifneq ($(fuzzcount), )
    TEST_COUNT = $(fuzzcount)
endif

ifeq ($(ARCH), x86)
	ARCH_OPT = x86
	ARCH_MK_FILE = Makefile.x86
	CSV_FILE_NAME = x86_perf.csv
	OUTDATA_DIR = x86_data
	ipp_func = *

	ipp_num = $(shell grep $(func) $(REDEF_FILE) | awk 'END{print NR}')
	nf = $(shell grep $(func) $(REDEF_FILE) | awk 'NR==1' | awk 'END{printf NF}')

ifneq ($(nf), 3)
	ipp_num = 0
endif

	ipp_func1 = $(shell grep $(func) $(REDEF_FILE) | awk 'NR==1' | awk '{print $$3}')
	nums = $(shell seq 1 128)

ifneq ($(ipp_num), 0)
ifneq ($(ipp_num), 1)
	ipp_func2 = $(shell grep $(func) $(REDEF_FILE) | awk 'NR==2' | awk '{print $$3}')
	part = $(shell for n in $(nums) ;\
	do \
		s1=`echo $(ipp_func1) | cut -c 1-$$n`;\
		s2=`echo $(ipp_func2) | cut -c 1-$$n`;\
		if [ $$s1 != $$s2 ]; then \
			n=`expr $$n - 1`;\
			echo $(ipp_func1) | cut -c 1-$$n;\
			break;\
		fi \
	done)

	final = $(shell echo $(func) | sed 's/\(.*\)\(.\)/\2/')

ifeq ($(final), *)
	ipp_func = $(part)*
else
	ipp_func = $(part)
endif

endif
endif

	diff_func = $(ipp_func)
	is_ipp = $(shell echo $(func) | cut -c 1-3)

ifeq ($(is_ipp), ipp)
	diff_func = $(func)
endif

ifeq ($(ipp_num), 1)
	diff_func = $(ipp_func1)
endif

else
	ARCH_OPT = arm
	ARCH_MK_FILE = Makefile.am
	CSV_FILE_NAME = arm_perf.csv
	OUTDATA_DIR = arm_data
	diff_func = $(func)
endif

all: $(ARCH_OPT)

perf:
	rm -f $(PWD)/$(CSV_FILE_NAME)
	make -C $(ROOT_DIR)/test/build/perftest/ -f $(ARCH_MK_FILE) -j16 omp=$(omp)

func:
	make -C $(ROOT_DIR)/test/build/functest/ -f $(ARCH_MK_FILE) -j16

chmodpermission:
	chmod a+x ../gtest-parallel/gtest-parallel

googletest:
	cd $(GTEST_DOWNLOAD_DIR);\
	sh download.sh;\
	mkdir -p $(GOOGLE_TEST_DIR)/build
	cd $(GOOGLE_TEST_DIR)/build/;\
	cmake $(GOOGLE_TEST_DIR);\
	cd $(PWD)/
	make -C $(GOOGLE_TEST_DIR)/build/ -j16

	@cp -u $(GOOGLE_TEST_DIR)/build/googlemock/*.a $(ROOT_DIR)/test/test_tool_bins/gtest/
	@cp -u $(GOOGLE_TEST_DIR)/build/googlemock/gtest/*.a $(ROOT_DIR)/test/test_tool_bins/gtest/

test: chmodpermission googletest
	make func
	make perf

rpmperftest:
	rm -f $(PWD)/$(CSV_FILE_NAME)
	make -C $(ROOT_DIR)/test/build/perftest/ -f $(ARCH_MK_FILE) -j16 rpm=$(RPM)

rpmfunctest:
	make -C $(ROOT_DIR)/test/build/functest/ -f $(ARCH_MK_FILE) -j16 rpm=$(RPM)

rpmtest: chmodpermission googletest
	make rpmfunctest
	make rpmperftest

KTAG_APPIDlib:
ifeq ("$(cover)", "y")
	sed -i 's/\bTRUE\b/FALSE/g' $(CMAKE_IN_FILE)
endif
	sh $(ROOT_DIR)/build.sh util
	cd $(KTAG_APPID_OBJ_DIR)/;\
	cmake $(ROOT_DIR) -DKTAG_APPID_TOOLCHAIN_INFO:STRING=${KTAG_APPID_C_TOOLCHAIN} \
		-DKTAG_APPID_VERSION_INFO=${KTAG_APPID_INFO_VERSION} \
		-DKTAG_APPID_COMPONENT_NAME:STRING=${KTAG_APPID_INFO_COMPONENT_NAME} \
		-DKTAG_APPID_SOFTWARE_NAME:STRING=${KTAG_APPID_INFO_SOFTWARE_NAME} \
		-DKTAG_APPID_PRODUCT_VERSION:STRING=${KTAG_APPID_INFO_PRODUCT_VERSION} \
		-DENABLE_BUILD_LIB=ON \
		-DKTAG_ENABLE_HIDDEN_VISIBILITY=OFF \
		$(WITH_OMP) $(WITH_COVER) $(WITH_ASAN) $(IPP_2021);\
	env LD_LIBRARY_PATH="$(KTAG_BUILD_LIBRARY_PATH)" make -C $(KTAG_APPID_OBJ_DIR)/ -j16

arm: KTAG_APPIDlib
	make test

x86: test

rpm: rpmtest

rfunc:
	make -C $(ROOT_DIR)/test/build/functest/ -f $(ARCH_MK_FILE) run func=$(diff_func)

rperf:
	make -C $(ROOT_DIR)/test/build/perftest/ -f $(ARCH_MK_FILE) run func=$(diff_func)

run: rfunc rperf

rrfunc:
	make -C $(ROOT_DIR)/test/build/functest/ -f $(ARCH_MK_FILE) rrun func=$(diff_func)

rrperf:
	make -C $(ROOT_DIR)/test/build/perftest/ -f $(ARCH_MK_FILE) rrun func=$(diff_func)

rrun: rrfunc rrperf

fuzz:
	sh $(ROOT_DIR)/build.sh util
	cmake -S $(ROOT_DIR) -B $(FUZZ_SOURCE_DIR)/product-build \
		-DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
		-DKTAG_APPID_VERSION_INFO=$(KTAG_APPID_INFO_VERSION) \
		-DKTAG_APPID_PRODUCT_VERSION:STRING=$(KTAG_APPID_INFO_PRODUCT_VERSION) \
		-DKTAG_BUILD_FUZZING=ON -DENABLE_TEST_COVERAGE=OFF \
		-DENABLE_BUILD_LIB=ON -DKTAG_ENABLE_HIDDEN_VISIBILITY=OFF \
		-DKTAG_BUILD_FEATURE_PLUGINS=ON -DKTAG_BUILD_PROXY_FEATURES=ON
	cmake --build $(FUZZ_SOURCE_DIR)/product-build --parallel 16
	cmake -S $(FUZZ_SOURCE_DIR) -B $(FUZZ_BUILD_DIR) \
		-DCMAKE_C_COMPILER=clang \
		-DCMAKE_CXX_COMPILER=clang++
	cmake --build $(FUZZ_BUILD_DIR) --parallel 16

rfuzz:
	@test -x "$(FUZZ_BUILD_DIR)/ktag_fuzzer" || \
		(echo "missing fuzz binary; run 'make fuzz' first"; exit 1)
	env -u LLVM_PROFILE_FILE \
		LD_LIBRARY_PATH=$(KTAG_APPID_OUTPUT_DIR):$(ROOT_DIR)/util/onnxruntime-linux-aarch64-1.22.0/lib:$$LD_LIBRARY_PATH \
		$(FUZZ_BUILD_DIR)/ktag_fuzzer \
		$(if $(fuzzcount),-runs=$(fuzzcount),) $(fuzzargs)

asan: chmodpermission googletest
	$(MAKE) KTAG_APPIDlib cover=asan
	$(MAKE) func cover=asan

rasan:
	make -C $(ROOT_DIR)/test/build/functest/ -f $(ARCH_MK_FILE) asanrun func=$(diff_func)

omptest:
	@sed -i "$(line_num2)c $(PERF_TEST_NUM) 1" $(PERF_TEST_CFG_FILE)

	rm -f $(PWD)/$(NO_OMP_RESULT_FILE)
	make omp=n;
	@for i in $(loop_seq);\
	do \
		rm -f $(PWD)/$(CSV_FILE_NAME);\
		sed -i "$(line_num1)c $(PERF_TEST_LEN) $$i" $(PERF_TEST_CFG_FILE);\
		make rperf func=$(func);\
		echo test_len=$$i >> $(PWD)/$(NO_OMP_RESULT_FILE);\
		cat $(PWD)/$(CSV_FILE_NAME) | awk -F"," '{print $$1,$$NF}' | grep -v function_name >> $(PWD)/$(NO_OMP_RESULT_FILE);\
	done

	rm -f $(PWD)/$(OMP_RESULT_FILE)
	make omp=y;
	@for i in $(loop_seq);\
	do \
		rm -f $(PWD)/$(CSV_FILE_NAME);\
		sed -i "$(line_num1)c $(PERF_TEST_LEN) $$i" $(PERF_TEST_CFG_FILE);\
		make rperf func=$(func);\
		echo test_len=$$i >> $(PWD)/$(OMP_RESULT_FILE);\
		cat $(PWD)/$(CSV_FILE_NAME) | awk -F"," '{print $$1,$$NF}' | grep -v function_name >> $(PWD)/$(OMP_RESULT_FILE);\
	done

	@sed -i "$(line_num1)c $(PERF_TEST_LEN) ${test_len_old}" $(PERF_TEST_CFG_FILE)
	@sed -i "$(line_num2)c $(PERF_TEST_NUM) ${test_num_old}" $(PERF_TEST_CFG_FILE)

clean:
	make -C $(ROOT_DIR)/test/build/perftest/ -f $(ARCH_MK_FILE) clean
	make -C $(ROOT_DIR)/test/build/functest/ -f $(ARCH_MK_FILE) clean
	@if [ -e "$(FUZZ_BUILD_DIR)/Makefile" ]; then \
		cmake --build "$(FUZZ_BUILD_DIR)" --target clean; \
	fi
	rm -f $(PWD)/$(CSV_FILE_NAME)
	#rm -rf $(GOOGLE_TEST_DIR)/build
	#rm -rf $(ROOT_DIR)/test/test_tool_bins/gtest/*.a
	rm -f $(PWD)/*.txt

help:
	@echo "Usage:"
	@echo " "
	@echo "make <target> [options]"
	@echo " "
	@echo "To enable incremental compilation, you'd better synchronize your compile machine time to"
	@echo "coding machine, the command is: [sudo date -s 'hh:mm:ss yy-mm-dd']"
	@echo " "
	@echo "Options:"
	@echo "  omp=y              -- make with omp (arm only)"
	@echo "  omp=n              -- make without omp (arm only)"
	@echo "  func=<funcname>    -- run function(s)"
	@echo "  fuzzcount=<count>  -- number of LibFuzzer runs"
	@echo "  fuzzargs='<args>'  -- additional LibFuzzer arguments"
	@echo "  fuzzmodel=<path>   -- optional Schema-bound inference model package"
	@echo " "
	@echo "Target:"
	@echo "  all                -- default"
	@echo "  fuzz               -- make fuzztest target"
	@echo "  run                -- run functest and perftest"
	@echo "  rfunc              -- run functest"
	@echo "  rperf              -- run perftest"
	@echo "  rfuzz              -- run fuzztest"
	@echo "  clean              -- clean project"
	@echo " "
	@echo "Examples:"
	@echo "  make                       -- make all target"
	@echo "  make omp=y                 -- make with omp (arm only)"
	@echo "  make omp=n                 -- make without omp (arm only)"
	@echo "  make run func=*            -- run all functest and perftest case"
	@echo "  make rfunc func=funcname   -- run a functest case"
	@echo "  make rperf func=funcname*  -- run a series of perftest case"
	@echo "  make readi func=funcname   -- read input test data"
	@echo "  make reado func=funcname   -- read output test data"
	@echo "  make omptest start=1 end=100 func=funcname   -- do omp test"
