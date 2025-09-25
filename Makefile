CXX := g++
CXXFLAGS := -std=c++20 -O2 -fPIC -Wall -Wextra
INCLUDE := -Iinclude

LDLIBS_HOST := -lssl -lcrypto -lboost_system -lpthread -ldl
LDLIBS_PLUG := -lssl -lcrypto -lboost_system -pthread -lz

# Paths
PLUG_DIR     := plugins
PLUG_YT_DIR  := $(PLUG_DIR)/yt_mitm
PLUG_ADM_DIR := $(PLUG_DIR)/admin_list
PLUG_GGL_DIR := $(PLUG_DIR)/google_search

# Targets
HOST := forward_proxy_mitm
HOST_SRCS := src/ProcessorManager.cpp src/forward_proxy_mitm.cpp

PLUGINS := \
  $(PLUG_DIR)/libyt_mitm.so \
  $(PLUG_DIR)/libadmin_list.so \
  $(PLUG_DIR)/libgoogle_search.so

PLUG_YT_SRC  := $(PLUG_YT_DIR)/yt_mitm.cpp
PLUG_ADM_SRC := $(PLUG_ADM_DIR)/admin_list.cpp
PLUG_GGL_SRC := $(PLUG_GGL_DIR)/google_search.cpp

all: $(PLUGINS) $(HOST)

# Host
$(HOST): $(HOST_SRCS) include/IProxyProcessor.hpp src/ProcessorManager.hpp
	$(CXX) $(CXXFLAGS) $(INCLUDE) -o $@ $(HOST_SRCS) $(LDLIBS_HOST)

# Plugins -> dejan el .so en plugins/
$(PLUG_DIR)/libyt_mitm.so: $(PLUG_YT_SRC) include/IProxyProcessor.hpp | $(PLUG_DIR)
	$(CXX) $(CXXFLAGS) $(INCLUDE) -shared -o $@ $(PLUG_YT_SRC) $(LDLIBS_PLUG)

$(PLUG_DIR)/libadmin_list.so: $(PLUG_ADM_SRC) include/IProxyProcessor.hpp | $(PLUG_DIR)
	$(CXX) $(CXXFLAGS) $(INCLUDE) -shared -o $@ $(PLUG_ADM_SRC) -lboost_system -pthread

# Google redirect -> DDG Lite (no necesita libs extra)
$(PLUG_DIR)/libgoogle_search.so: $(PLUG_GGL_SRC) include/IProxyProcessor.hpp | $(PLUG_DIR)
	$(CXX) $(CXXFLAGS) $(INCLUDE) -shared -o $@ $(PLUG_GGL_SRC)

$(PLUG_DIR):
	mkdir -p $(PLUG_DIR)

run: all
	./$(HOST) 127.0.0.1 3128 "$$HOME/.local/share/mitm/leafs" "$$HOME/.local/share/mitm/gen-site-cert.sh"

clean:
	rm -f $(HOST) $(PLUGINS)

.PHONY: all run clean
