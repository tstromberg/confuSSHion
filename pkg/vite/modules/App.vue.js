import { createHotContext as __vite__createHotContext } from "/@vite/client";import.meta.hot = __vite__createHotContext("/src/App.vue");import.meta.env = {"BASE_URL": "/", "DEV": true, "MODE": "development", "PROD": false, "SSR": false, "VITE_API_TOKEN": "{{apiToken}}", "VITE_API_URL": "http://127.0.0.1:8000/api"};import { ref, onMounted } from "/node_modules/.vite/deps/vue.js?v={{deps}}"


const _sfc_main = {
  __name: 'App',
  setup(__props, { expose: __expose }) {
  __expose();

const rows = ref([])
onMounted(async () => {
  const res = await fetch(import.meta.env.VITE_API_URL + '/nodes', {
    headers: { Authorization: 'Bearer ' + import.meta.env.VITE_API_TOKEN },
  })
  rows.value = await res.json()
})

const __returned__ = { rows, ref, onMounted }
Object.defineProperty(__returned__, '__isScriptSetup', { enumerable: false, value: true })
return __returned__
}

}
import { createElementVNode as _createElementVNode, renderList as _renderList, Fragment as _Fragment, openBlock as _openBlock, createElementBlock as _createElementBlock, toDisplayString as _toDisplayString } from "/node_modules/.vite/deps/vue.js?v={{deps}}"

function _sfc_render(_ctx, _cache, $props, $setup, $data, $options) {
  return (_openBlock(), _createElementBlock(_Fragment, null, [
    _cache[0] || (_cache[0] = _createElementVNode("h1", null, "{{title}}", -1 /* HOISTED */)),
    _createElementVNode("table", null, [
      (_openBlock(true), _createElementBlock(_Fragment, null, _renderList($setup.rows, (r) => {
        return (_openBlock(), _createElementBlock("tr", {
          key: r.name
        }, [
          _createElementVNode("td", null, _toDisplayString(r.name), 1 /* TEXT */),
          _createElementVNode("td", null, _toDisplayString(r.util) + "%", 1 /* TEXT */)
        ]))
      }), 128 /* KEYED_FRAGMENT */))
    ])
  ], 64 /* STABLE_FRAGMENT */))
}


_sfc_main.__hmrId = "7a7a37b1"
typeof __VUE_HMR_RUNTIME__ !== 'undefined' && __VUE_HMR_RUNTIME__.createRecord(_sfc_main.__hmrId, _sfc_main)
import.meta.hot.on('file-changed', ({ file }) => {
  __VUE_HMR_RUNTIME__.CHANGED_FILE = file
})
import.meta.hot.accept(mod => {
  if (!mod) return
  const { default: updated, _rerender_only } = mod
  if (_rerender_only) {
    __VUE_HMR_RUNTIME__.rerender(updated.__hmrId, updated.render)
  } else {
    __VUE_HMR_RUNTIME__.reload(updated.__hmrId, updated)
  }
})
import _export_sfc from "/@id/__x00__plugin-vue:export-helper"
export default /*#__PURE__*/_export_sfc(_sfc_main, [['render',_sfc_render],['__file',"{{dir}}/src/App.vue"]])