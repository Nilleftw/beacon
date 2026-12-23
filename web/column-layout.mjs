const unique = values => [...new Set(values)];

export function normalizeColumns(saved,keys,defaults,required){
 const order=[...unique([...(Array.isArray(saved?.order)?saved.order:[]),...keys])].filter(key=>keys.includes(key));
 const visible=new Set(Array.isArray(saved)?saved:Array.isArray(saved?.visible)?saved.visible:defaults);
 for(const key of required)visible.add(key);
 return {order,visible:order.filter(key=>visible.has(key))};
}

export function shownColumns(headers,layout){
 const byKey=new Map(headers.map(header=>[header[0],header]));
 return layout.order.filter(key=>layout.visible.includes(key)&&byKey.has(key)).map(key=>byKey.get(key));
}

export function moveColumn(layout,key,delta,pinned){
 const movable=layout.order.filter(value=>layout.visible.includes(value)&&!pinned.includes(value));
 const from=movable.indexOf(key), neighbor=movable[from+delta];
 if(from<0||!neighbor)return layout;
 return {...layout,order:layout.order.map(value=>value===key?neighbor:value===neighbor?key:value)};
}

export function visibleFilters(filters,headers){
 return Object.fromEntries(Object.entries(filters).filter(([key])=>headers.some(([name])=>name===key)));
}
