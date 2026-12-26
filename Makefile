CXX      ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -pthread
SRC_DIR   = cpp/src
LIB_SRC   = $(SRC_DIR)/parser.cpp $(SRC_DIR)/flow_table.cpp $(SRC_DIR)/signature.cpp $(SRC_DIR)/behavior.cpp \
            $(SRC_DIR)/pcap_file.cpp
ENGINE_SRC = $(SRC_DIR)/main.cpp $(SRC_DIR)/pcap_api.cpp $(LIB_SRC)
HEADERS   = $(wildcard $(SRC_DIR)/*.hpp)

# Windows flags (used by "make windows" and by plain "make" inside an MSYS2/MinGW shell on Windows)
WIN_FLAGS = -Icpp/third_party/pcap -static -pthread
# whole-archive: a known MinGW fix so std::thread works in fully static programs
WIN_LIBS  = -Wl,--whole-archive -lpthread -Wl,--no-whole-archive -lws2_32

ifeq ($(OS),Windows_NT)
  EXE      = .exe
  PLATFORM_FLAGS = $(WIN_FLAGS)
  PLATFORM_LIBS  = $(WIN_LIBS)
  TEST_LIBS      = $(WIN_LIBS)
else
  EXE      =
  PLATFORM_FLAGS =
  PLATFORM_LIBS  = -lpcap
  TEST_LIBS      =
endif

all: build/nids_engine$(EXE)

build/nids_engine$(EXE): $(ENGINE_SRC) $(HEADERS)
	@mkdir -p build
	$(CXX) $(CXXFLAGS) $(PLATFORM_FLAGS) -o $@ $(ENGINE_SRC) $(PLATFORM_LIBS)

build/test_core$(EXE): cpp/tests/test_core.cpp $(LIB_SRC) $(HEADERS)
	@mkdir -p build
	$(CXX) $(CXXFLAGS) $(PLATFORM_FLAGS) -I$(SRC_DIR) -o $@ cpp/tests/test_core.cpp $(LIB_SRC) $(TEST_LIBS)

test: build/test_core$(EXE)
	./build/test_core$(EXE)

# Cross-compile the Windows engine from Linux (needs: sudo apt install g++-mingw-w64-x86-64-posix)
WIN_CXX ?= x86_64-w64-mingw32-g++-posix
windows:
	@mkdir -p bin build
	$(WIN_CXX) -std=c++17 -O2 -Wall -Wextra $(WIN_FLAGS) -o bin/nids_engine.exe $(ENGINE_SRC) $(WIN_LIBS)
	$(WIN_CXX) -std=c++17 -O2 -Wall -Wextra $(WIN_FLAGS) -I$(SRC_DIR) -o bin/test_core.exe cpp/tests/test_core.cpp $(LIB_SRC) $(WIN_LIBS)

# Let the engine capture packets without running everything as root (Linux only).
setcap: build/nids_engine
	sudo setcap cap_net_raw,cap_net_admin=eip build/nids_engine
	getcap build/nids_engine

clean:
	rm -rf build

.PHONY: all test setcap clean windows
