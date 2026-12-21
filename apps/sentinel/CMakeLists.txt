# sentinel: the attached UE's RRC/NAS control plane as Rayhunter-style observations and alerts on USB.
# A host dashboard (tools/sentinel/sentinel.py) turns the JSON lines into the green/red status view.
cmake_minimum_required(VERSION 3.22)

set(ENV{IDF_COMPONENT_MANAGER} 0)
set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/../../components")

set(SDKCONFIG_DEFAULTS "${CMAKE_CURRENT_LIST_DIR}/../../components/lte_netif/sdkconfig.lte"
                       "${CMAKE_CURRENT_LIST_DIR}/sdkconfig.defaults")
# Transmitting is lab-only, exactly as for lte_sockets. Without LTE_SENTINEL_LAB the image cannot transmit.
if(DEFINED ENV{LTE_SENTINEL_LAB})
  set(lab_cell "${CMAKE_CURRENT_LIST_DIR}/../../private/lab_cell/sdkconfig.cell")
  if(NOT EXISTS "${lab_cell}")
    message(FATAL_ERROR "LTE_SENTINEL_LAB: no lab cell ${lab_cell} (docs/getting-started.md, \"Your cell\")")
  endif()
  list(APPEND SDKCONFIG_DEFAULTS "${CMAKE_CURRENT_LIST_DIR}/sdkconfig.lab" "${lab_cell}")
endif()

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
idf_build_set_property(MINIMAL_BUILD ON)
project(sentinel)