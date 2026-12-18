// SPDX-License-Identifier: MIT
// The example uses locally drawn, fictional screens. No external images or fonts.
globalThis.DemoSample = function DemoSample() {
  'use strict'
  const canvas = document.createElement('canvas')
  canvas.width = 1280
  canvas.height = 800
  const c = canvas.getContext('2d')
  const navy = '#11223b', ink = '#16293e', gray = '#62748a', edge = '#dfe6ed'
  const teal = '#008a78', mint = '#4ce0bc', orange = '#f78d45', purple = '#8574de'
  const white = '#ffffff', rail = '#b2c1d7', tau = 2 * Math.PI
  function box(x,y,w,h,r,fill,stroke) {
    c.beginPath()
    c.roundRect(x,y,w,h,r)
    if (fill) { c.fillStyle = fill; c.fill() }
    if (stroke) { c.strokeStyle = stroke; c.lineWidth = 1.6; c.stroke() }
  }
  function text(label,x,y,size,weight=500,color=ink,align='left') {
    c.font = weight+' '+size+'px Arial, sans-serif'
    c.fillStyle = color
    c.textAlign = align
    c.textBaseline = 'middle'
    c.fillText(label,x,y)
  }
  function dot(x,y,r,color) {
    c.fillStyle = color
    c.beginPath()
    c.arc(x,y,r,0,tau)
    c.fill()
  }
  function stroke(d,color,width=2.5) {
    c.strokeStyle = color
    c.lineWidth = width
    c.lineJoin = 'round'
    c.lineCap = 'round'
    c.stroke(new Path2D(d))
  }
  const icons = [
    'M1 1h9v9H1z M16 1h9v9h-9z M1 16h9v9H1z M16 16h9v9h-9z',
    'M1 8L13 1l12 7-12 7z M1 14l12 7 12-7 M1 20l12 7 12-7',
    'M18 8a6 6 0 1 1-12 0 6 6 0 0 1 12 0 M1 25c0-11 22-11 22 0',
    'M3 2h14l6 6v17H3z M16 2v7h7 M8 14h10 M8 19h7',
    'M1 24V14 M12 24V2 M23 24V9'
  ]
  function frame(page,title,subtitle) {
    box(0,0,1280,800,0,'#f6f8fb')
    box(0,0,232,800,0,navy)
    c.save()
    c.translate(50,61)
    c.rotate(-0.65)
    c.lineWidth = 4
    c.strokeStyle = mint
    c.beginPath()
    c.ellipse(0,0,26,12,0,0,tau)
    c.stroke()
    dot(0,0,6,white)
    dot(2,-12,5,mint)
    c.restore()
    text('Orbit',91,62,40,700,white)
    text('WORKSPACE',30,153,16,700,rail)
    ;['Overview','Sources','Audience','Pages','Reports'].forEach((label,i)=>{
      const y = 211+i*66
      const active = i===page
      if(active) box(15,y-26,202,54,11,'#214555')
      c.save()
      c.translate(32,y-13)
      stroke(icons[i],active ? mint : rail,2.2)
      c.restore()
      text(label,77,y+1,23,active ? 700 : 500,active ? white : rail)
    })
    stroke('M26 684H205','#35435b',1.5)
    dot(52,735,24,'#ffe1c6')
    text('A',52,736,23,700,'#a44620','center')
    text('Atlas Co.',92,735,21,700,white)
    text(title,274,69,42,700)
    text(subtitle,275,118,22,500,gray)
    if(page===0 || title==='Traffic sources') {
      box(985,45,251,60,12,white,edge)
      box(1008,63,24,23,4,null,gray)
      stroke('M1014 60v6 M1026 60v6 M1009 70h22 M1195 72l7 7 7-7',gray)
      text('Apr 1 – 30',1050,76,22,600)
    }
  }
  function curve(values,x,y,w,h,color,area=false,width=4) {
    const step = w/(values.length-1)
    const heights = values.map(v=>y+h-h*v)
    const path = new Path2D()
    path.moveTo(x,heights[0])
    heights.slice(1).forEach((p,i)=>{
      const mid = x+(i+0.5)*step
      path.bezierCurveTo(mid,heights[i],mid,p,x+(i+1)*step,p)
    })
    if(area) {
      const shade = c.createLinearGradient(0,y,0,y+h)
      shade.addColorStop(0,'rgba(0,172,146,.21)')
      shade.addColorStop(1,'rgba(0,172,146,.01)')
      const filled = new Path2D(path)
      filled.lineTo(x+w,y+h)
      filled.lineTo(x,y+h)
      filled.closePath()
      c.fillStyle = shade
      c.fill(filled)
    }
    c.strokeStyle = color
    c.lineWidth = width
    c.stroke(path)
    if(area) {
      dot(x+w,heights.at(-1),8,white)
      dot(x+w,heights.at(-1),5,color)
    }
  }
  function stat(x,label,value,rate,data,color) {
    box(x,164,306,160,17,white,edge)
    text(label,x+23,198,22,600,gray)
    text(value,x+22,252,40,700)
    box(x+22,282,94,28,8,'#dff7ed')
    text('+'+rate+'%',x+69,297,18,700,'#06725c','center')
    curve(data,x+175,216,108,65,color,false,3.5)
  }
  function action(x,y,w,label,download=false) {
    box(x,y,w,57,12,'#007d6e')
    text(label,x+23,y+30,22,700,white)
    c.save()
    c.translate(x+w-34,y+28)
    stroke(download ? 'M0-11v15 M-7-2l7 7 7-7 M-10 5v6h20V5' : 'M-10 0H9 M2-7l7 7-7 7',white)
    c.restore()
  }
  function legend(x,y,color,label) {
    dot(x,y,7,color)
    text(label,x+17,y+1,20,500,gray)
  }
  const steps = []
  function snapshot(title,body,x,y) {
    steps.push({title,body,x:x/12.8,y:y/8,masks:0,image:canvas.toDataURL('image/png')})
  }

  frame(0,'Overview','A snapshot of your website activity')
  stat(274,'Visitors','24,810','18.6',[.23,.35,.3,.62,.47,.65,.55,.95],teal)
  stat(602,'Page views','68,412','12.4',[.18,.38,.54,.31,.66,.58,.84,.75],purple)
  stat(930,'Signups','1,240','9.2',[.44,.26,.5,.3,.59,.49,.81,.94],orange)
  box(274,349,962,410,18,white,edge)
  text('Daily visitors',303,402,28,700)
  legend(546,402,teal,'April')
  legend(666,402,orange,'March')
  action(1002,373,205,'See sources')
  ;['1,500','1,000','500','0'].forEach((label,i)=>{
    const y = 468+74*i
    text(label,364,y,18,500,gray,'right')
    stroke('M385 '+y+'H1190',edge,1.5)
  })
  ;['Apr 1','Apr 8','Apr 15','Apr 22','Apr 30'].forEach((label,i)=>text(label,398+192*i,725,18,500,gray,'center'))
  curve([.19,.27,.23,.36,.32,.41,.29,.37,.42,.38,.47,.42,.49,.39,.51,.55,.44,.58,.65,.55,.64,.59,.7],385,468,805,222,orange,false,3.5)
  curve([.32,.41,.37,.49,.4,.57,.54,.61,.52,.69,.58,.71,.8,.68,.77,.60,.73,.82,.76,.9,.83,.86,.96],385,468,805,222,teal,true,5)
  snapshot('Find your traffic sources','Open See sources to discover which channels brought people to your site in April.',1173,401)

  frame(1,'Traffic sources','Compare channels by visitor count')
  box(274,164,962,595,18,white,edge)
  text('Visitor mix',306,217,28,700)
  const channels = [
    ['Organic search','10,420','42%',teal],
    ['Direct','7,443','30%',purple],
    ['Referral','4,466','18%',orange],
    ['Social','2,481','10%','#5cace0']
  ]
  let a = -Math.PI/2
  channels.forEach(([,number,share,color])=>{
    const b = a + parseInt(share,10)*tau/100
    c.beginPath()
    c.arc(469,464,129,a+.023,b-.023)
    c.strokeStyle = color
    c.lineWidth = 47
    c.lineCap = 'butt'
    c.stroke()
    a = b
  })
  text('24,810',469,451,41,700,ink,'center')
  text('Visitors',469,494,22,500,gray,'center')
  text('Channel',694,293,20,600,gray)
  text('Visitors',1053,293,20,600,gray,'right')
  text('Share',1141,293,20,600,gray,'right')
  channels.forEach(([name,visits,share,color],i)=>{
    const y = 365+i*84
    if(!i) box(668,y-38,538,76,12,'#e1f8ef')
    else stroke('M685 '+(y+42)+'H1190',edge,1.5)
    dot(700,y,9,color)
    text(name,724,y,22,600)
    text(visits,1053,y,22,600,ink,'right')
    text(share,1141,y,21,500,gray,'right')
    stroke('M1172 '+(y-6)+'l6 6-6 6',gray)
  })
  snapshot('Inspect organic search','Search brought in 42% of visitors. Select that channel to see the pages they landed on.',1176,365)

  frame(1,'Organic search','Traffic sources  /  Organic search  /  April')
  action(1032,46,204,'Export CSV',true)
  box(274,164,962,214,18,white,edge)
  text('Search visitors',307,216,22,600,gray)
  text('10,420',306,277,50,700)
  text('+22.4% vs March',308,336,21,600,teal)
  const bars = [30,44,39,51,54,38,65,48,79,58,86,76,69,94,80,97,88,103,92,123,102,134]
  bars.forEach((v,i)=>box(605+i*27,338-v,17,v,5,i===21?orange:'#21ad97'))
  box(274,399,962,360,18,white,edge)
  text('Top landing pages',307,450,28,700)
  text('Visitors',1167,450,21,600,gray,'right')
  ;[['/home','4,500',1],['/pricing','2,860',.636],['/guides','1,840',.409],['/blog','1,220',.271]].forEach(([path,visits,f],i)=>{
    const y = 521+i*61
    text(path,308,y,23,600)
    box(532,y-8,440,16,8,'#ebf1f5')
    box(532,y-8,440*f,16,8,teal)
    text(visits,1167,y,23,600,ink,'right')
  })
  snapshot('Export the breakdown','The home page drew 4,500 visitors from search. In Orbit, Export CSV saves the page breakdown. This sample ends here.',1202,74)
  return {name:'Explore Orbit analytics',steps}
}
