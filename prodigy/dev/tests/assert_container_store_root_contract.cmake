if(NOT DEFINED PRODIGY_ROOT)
   message(FATAL_ERROR "PRODIGY_ROOT is required")
endif()

# The container store root has one definition.  Every product path into the
# app or system store derives from ContainerStoreRoot, which defaults to the
# production layout; unit tests point it at a private directory.
set(_definition "${PRODIGY_ROOT}/prodigy/container.store.root.h")
set(_failures "")

file(GLOB_RECURSE _product_sources
   LIST_DIRECTORIES false
   "${PRODIGY_ROOT}/prodigy/*.h" "${PRODIGY_ROOT}/prodigy/*.hpp" "${PRODIGY_ROOT}/prodigy/*.c"
   "${PRODIGY_ROOT}/prodigy/*.cc" "${PRODIGY_ROOT}/prodigy/*.cpp"
   "${PRODIGY_ROOT}/switchboard/*.h" "${PRODIGY_ROOT}/switchboard/*.cpp" "${PRODIGY_ROOT}/switchboard/*.c"
   "${PRODIGY_ROOT}/networking/*.h" "${PRODIGY_ROOT}/networking/*.cpp"
   "${PRODIGY_ROOT}/services/*.h" "${PRODIGY_ROOT}/services/*.cpp"
   "${PRODIGY_ROOT}/enums/*.h" "${PRODIGY_ROOT}/macros/*.h" "${PRODIGY_ROOT}/ebpf/*.h" "${PRODIGY_ROOT}/ebpf/*.c"
   "${PRODIGY_ROOT}/*.h")
set(_scanned 0)
foreach(_source IN LISTS _product_sources)
   if(_source STREQUAL _definition OR _source MATCHES "/prodigy/dev/")
      continue()
   endif()
   math(EXPR _scanned "${_scanned} + 1")
   file(READ "${_source}" _text)
   foreach(_literal IN ITEMS "/containers/store" "/containers/system-store")
      string(FIND "${_text}" "${_literal}" _position)
      if(NOT _position EQUAL -1)
         string(APPEND _failures "\n  ${_source} names ${_literal}; derive it from ContainerStoreRoot")
      endif()
   endforeach()
endforeach()
if(_scanned LESS 100)
   message(FATAL_ERROR "container store root contract scanned only ${_scanned} product sources")
endif()

file(READ "${_definition}" _definition_text)
foreach(_required IN ITEMS
   "productionApp = \"/containers/store\"_ctv"
   "productionSystem = \"/containers/system-store\"_ctv")
   string(FIND "${_definition_text}" "${_required}" _position)
   if(_position EQUAL -1)
      string(APPEND _failures "\n  ${_definition} lost its production default: ${_required}")
   endif()
endforeach()

# One mechanism: no per-instance or per-call store root overrides.
file(GLOB_RECURSE _all_sources LIST_DIRECTORIES false
   "${PRODIGY_ROOT}/prodigy/*.h" "${PRODIGY_ROOT}/prodigy/*.cpp")
foreach(_source IN LISTS _all_sources)
   file(READ "${_source}" _text)
   foreach(_forbidden IN ITEMS "containerArtifactStoreRoot" "debugSystemStoreRoot" "AtRoot(")
      string(FIND "${_text}" "${_forbidden}" _position)
      if(NOT _position EQUAL -1)
         string(APPEND _failures "\n  ${_source} reintroduces a store root override: ${_forbidden}")
      endif()
   endforeach()
endforeach()

# A unit test that links the Brain, Neuron, Mothership, or the store itself
# moves the roots to a private directory before anything touches the store.
file(GLOB _unit_sources LIST_DIRECTORIES false "${PRODIGY_ROOT}/prodigy/dev/tests/*_unit.cpp")
foreach(_source IN LISTS _unit_sources)
   file(READ "${_source}" _text)
   if(_text MATCHES "#include <prodigy/(brain/brain\\.h|neuron/neuron\\.h|neuron/containers\\.h|containerstore\\.h|mothership/mothership\\.cpp)>")
      string(FIND "${_text}" "ContainerStoreTestRoot::install()" _position)
      if(_position EQUAL -1)
         string(APPEND _failures "\n  ${_source} reaches the container store without ContainerStoreTestRoot::install()")
      endif()
   endif()
endforeach()

if(NOT _failures STREQUAL "")
   message(FATAL_ERROR "container store root contract failed:${_failures}")
endif()
message(STATUS "container store root contract passed (${_scanned} product sources)")
