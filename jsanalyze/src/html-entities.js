// html-entities.js — HTML named character reference table (GENERATED DATA).
//
// Source: https://html.spec.whatwg.org/entities.json (the normative
// "named character references" table of the WHATWG HTML Standard):
// 2231 references = 2125 names that require a trailing `;`
// plus 106 legacy names that are also recognised without it.
//
// Encoding (ASCII-only so the browser bundle is charset-proof, and
// compact because it ships in that bundle):
//
//   SINGLE  comma-separated groups, one per distinct code point, in
//           ascending code-point order:  <delta>:<name>[/<name>...]
//           <delta> is the base-36 difference from the previous
//           group's code point (the first is relative to 0).
//   MULTI   comma-separated  <name>:<cp>.<cp>  entries (base-36 code
//           points) for the references that expand to two code points.
//
// A name followed by `!` is one of the legacy names that browsers
// also decode without the terminating semicolon. Names never include
// the leading `&` or the trailing `;`.
//
// To regenerate: fetch entities.json, group the `;`-terminated keys by
// code point as described above, and flag every name that also has a
// semicolon-less key. html.js decodes this table once at load time;
// test/html-conformance.test.js pins the entry counts and a checksum.

'use strict';

const SINGLE =
  '9:Tab,1:NewLine,n:excl,1:QUOT!/quot!,1:num,1:dollar,1:percnt,1:AMP!/amp!,1:apos,1:lpar,1:rpar,1:' +
  'ast/midast,1:plus,1:comma,2:period,1:sol,b:colon,1:semi,1:LT!/lt!,1:equals,1:GT!/gt!,1:quest,1:c' +
  'ommat,r:lbrack/lsqb,1:bsol,1:rbrack/rsqb,1:Hat,1:UnderBar/lowbar,1:DiacriticalGrave/grave,r:lbra' +
  'ce/lcub,1:VerticalLine/verbar/vert,1:rbrace/rcub,z:NonBreakingSpace/nbsp!,1:iexcl!,1:cent!,1:pou' +
  'nd!,1:curren!,1:yen!,1:brvbar!,1:sect!,1:Dot/DoubleDot/die/uml!,1:COPY!/copy!,1:ordf!,1:laquo!,1' +
  ':not!,1:shy!,1:REG!/circledR/reg!,1:macr!/strns,1:deg!,1:PlusMinus/plusmn!/pm,1:sup2!,1:sup3!,1:' +
  'DiacriticalAcute/acute!,1:micro!,1:para!,1:CenterDot/centerdot/middot!,1:Cedilla/cedil!,1:sup1!,' +
  '1:ordm!,1:raquo!,1:frac14!,1:frac12!/half,1:frac34!,1:iquest!,1:Agrave!,1:Aacute!,1:Acirc!,1:Ati' +
  'lde!,1:Auml!,1:Aring!/angst,1:AElig!,1:Ccedil!,1:Egrave!,1:Eacute!,1:Ecirc!,1:Euml!,1:Igrave!,1:' +
  'Iacute!,1:Icirc!,1:Iuml!,1:ETH!,1:Ntilde!,1:Ograve!,1:Oacute!,1:Ocirc!,1:Otilde!,1:Ouml!,1:times' +
  '!,1:Oslash!,1:Ugrave!,1:Uacute!,1:Ucirc!,1:Uuml!,1:Yacute!,1:THORN!,1:szlig!,1:agrave!,1:aacute!' +
  ',1:acirc!,1:atilde!,1:auml!,1:aring!,1:aelig!,1:ccedil!,1:egrave!,1:eacute!,1:ecirc!,1:euml!,1:i' +
  'grave!,1:iacute!,1:icirc!,1:iuml!,1:eth!,1:ntilde!,1:ograve!,1:oacute!,1:ocirc!,1:otilde!,1:ouml' +
  '!,1:div/divide!,1:oslash!,1:ugrave!,1:uacute!,1:ucirc!,1:uuml!,1:yacute!,1:thorn!,1:yuml!,1:Amac' +
  'r,1:amacr,1:Abreve,1:abreve,1:Aogon,1:aogon,1:Cacute,1:cacute,1:Ccirc,1:ccirc,1:Cdot,1:cdot,1:Cc' +
  'aron,1:ccaron,1:Dcaron,1:dcaron,1:Dstrok,1:dstrok,1:Emacr,1:emacr,3:Edot,1:edot,1:Eogon,1:eogon,' +
  '1:Ecaron,1:ecaron,1:Gcirc,1:gcirc,1:Gbreve,1:gbreve,1:Gdot,1:gdot,1:Gcedil,2:Hcirc,1:hcirc,1:Hst' +
  'rok,1:hstrok,1:Itilde,1:itilde,1:Imacr,1:imacr,3:Iogon,1:iogon,1:Idot,1:imath/inodot,1:IJlig,1:i' +
  'jlig,1:Jcirc,1:jcirc,1:Kcedil,1:kcedil,1:kgreen,1:Lacute,1:lacute,1:Lcedil,1:lcedil,1:Lcaron,1:l' +
  'caron,1:Lmidot,1:lmidot,1:Lstrok,1:lstrok,1:Nacute,1:nacute,1:Ncedil,1:ncedil,1:Ncaron,1:ncaron,' +
  '1:napos,1:ENG,1:eng,1:Omacr,1:omacr,3:Odblac,1:odblac,1:OElig,1:oelig,1:Racute,1:racute,1:Rcedil' +
  ',1:rcedil,1:Rcaron,1:rcaron,1:Sacute,1:sacute,1:Scirc,1:scirc,1:Scedil,1:scedil,1:Scaron,1:scaro' +
  'n,1:Tcedil,1:tcedil,1:Tcaron,1:tcaron,1:Tstrok,1:tstrok,1:Utilde,1:utilde,1:Umacr,1:umacr,1:Ubre' +
  've,1:ubreve,1:Uring,1:uring,1:Udblac,1:udblac,1:Uogon,1:uogon,1:Wcirc,1:wcirc,1:Ycirc,1:ycirc,1:' +
  'Yuml,1:Zacute,1:zacute,1:Zdot,1:zdot,1:Zcaron,1:zcaron,k:fnof,z:imped,1s:gacute,1u:jmath,3z:circ' +
  ',1:Hacek/caron,h:Breve/breve,1:DiacriticalDot/dot,1:ring,1:ogon,1:DiacriticalTilde/tilde,1:Diacr' +
  'iticalDoubleAcute/dblac,1g:DownBreve,3k:Alpha,1:Beta,1:Gamma,1:Delta,1:Epsilon,1:Zeta,1:Eta,1:Th' +
  'eta,1:Iota,1:Kappa,1:Lambda,1:Mu,1:Nu,1:Xi,1:Omicron,1:Pi,1:Rho,2:Sigma,1:Tau,1:Upsilon,1:Phi,1:' +
  'Chi,1:Psi,1:Omega/ohm,8:alpha,1:beta,1:gamma,1:delta,1:epsi/epsilon,1:zeta,1:eta,1:theta,1:iota,' +
  '1:kappa,1:lambda,1:mu,1:nu,1:xi,1:omicron,1:pi,1:rho,1:sigmaf/sigmav/varsigma,1:sigma,1:tau,1:up' +
  'si/upsilon,1:phi,1:chi,1:psi,1:omega,8:thetasym/thetav/vartheta,1:Upsi/upsih,3:phiv/straightphi/' +
  'varphi,1:piv/varpi,6:Gammad,1:digamma/gammad,j:kappav/varkappa,1:rhov/varrho,4:epsiv/straighteps' +
  'ilon/varepsilon,1:backepsilon/bepsi,b:IOcy,1:DJcy,1:GJcy,1:Jukcy,1:DScy,1:Iukcy,1:YIcy,1:Jsercy,' +
  '1:LJcy,1:NJcy,1:TSHcy,1:KJcy,2:Ubrcy,1:DZcy,1:Acy,1:Bcy,1:Vcy,1:Gcy,1:Dcy,1:IEcy,1:ZHcy,1:Zcy,1:' +
  'Icy,1:Jcy,1:Kcy,1:Lcy,1:Mcy,1:Ncy,1:Ocy,1:Pcy,1:Rcy,1:Scy,1:Tcy,1:Ucy,1:Fcy,1:KHcy,1:TScy,1:CHcy' +
  ',1:SHcy,1:SHCHcy,1:HARDcy,1:Ycy,1:SOFTcy,1:Ecy,1:YUcy,1:YAcy,1:acy,1:bcy,1:vcy,1:gcy,1:dcy,1:iec' +
  'y,1:zhcy,1:zcy,1:icy,1:jcy,1:kcy,1:lcy,1:mcy,1:ncy,1:ocy,1:pcy,1:rcy,1:scy,1:tcy,1:ucy,1:fcy,1:k' +
  'hcy,1:tscy,1:chcy,1:shcy,1:shchcy,1:hardcy,1:ycy,1:softcy,1:ecy,1:yucy,1:yacy,2:iocy,1:djcy,1:gj' +
  'cy,1:jukcy,1:dscy,1:iukcy,1:yicy,1:jsercy,1:ljcy,1:njcy,1:tshcy,1:kjcy,2:ubrcy,1:dzcy,5gj:ensp,1' +
  ':emsp,1:emsp13,1:emsp14,2:numsp,1:puncsp,1:ThinSpace/thinsp,1:VeryThinSpace/hairsp,1:NegativeMed' +
  'iumSpace/NegativeThickSpace/NegativeThinSpace/NegativeVeryThinSpace/ZeroWidthSpace,1:zwnj,1:zwj,' +
  '1:lrm,1:rlm,1:dash/hyphen,3:ndash,1:mdash,1:horbar,1:Verbar/Vert,2:OpenCurlyQuote/lsquo,1:CloseC' +
  'urlyQuote/rsquo/rsquor,1:lsquor/sbquo,2:OpenCurlyDoubleQuote/ldquo,1:CloseCurlyDoubleQuote/rdquo' +
  '/rdquor,1:bdquo/ldquor,2:dagger,1:Dagger/ddagger,1:bull/bullet,3:nldr,1:hellip/mldr,a:permil,1:p' +
  'ertenk,1:prime,1:Prime,1:tprime,1:backprime/bprime,4:lsaquo,1:rsaquo,4:OverBar/oline,3:caret,2:h' +
  'ybull,1:frasl,b:bsemi,8:qprime,8:MediumSpace,1:NoBreak,1:ApplyFunction/af,1:InvisibleTimes/it,1:' +
  'InvisibleComma/ic,21:euro,1b:TripleDot/tdot,1:DotDot,12:Copf/complexes,3:incare,5:gscr,1:Hilbert' +
  'Space/Hscr/hamilt,1:Hfr/Poincareplane,1:Hopf/quaternions,1:planckh,1:hbar/hslash/planck/plankv,1' +
  ':Iscr/imagline,1:Ifr/Im/image/imagpart,1:Laplacetrf/Lscr/lagran,1:ell,2:Nopf/naturals,1:numero,1' +
  ':copysr,1:weierp/wp,1:Popf/primes,1:Qopf/rationals,1:Rscr/realine,1:Re/Rfr/real/realpart,1:Ropf/' +
  'reals,1:rx,4:TRADE/trade,2:Zopf/integers,3:mho,1:Zfr/zeetrf,1:iiota,3:Bernoullis/Bscr/bernou,1:C' +
  'ayleys/Cfr,2:escr,1:Escr/expectation,1:Fouriertrf/Fscr,2:Mellintrf/Mscr/phmmat,1:order/orderof/o' +
  'scr,1:alefsym/aleph,1:beth,1:gimel,1:daleth,d:CapitalDifferentialD/DD,1:DifferentialD/dd,1:Expon' +
  'entialE/ee/exponentiale,1:ImaginaryI/ii,b:frac13,1:frac23,1:frac15,1:frac25,1:frac35,1:frac45,1:' +
  'frac16,1:frac56,1:frac18,1:frac38,1:frac58,1:frac78,1e:LeftArrow/ShortLeftArrow/larr/leftarrow/s' +
  'larr,1:ShortUpArrow/UpArrow/uarr/uparrow,1:RightArrow/ShortRightArrow/rarr/rightarrow/srarr,1:Do' +
  'wnArrow/ShortDownArrow/darr/downarrow,1:LeftRightArrow/harr/leftrightarrow,1:UpDownArrow/updowna' +
  'rrow/varr,1:UpperLeftArrow/nwarr/nwarrow,1:UpperRightArrow/nearr/nearrow,1:LowerRightArrow/searr' +
  '/searrow,1:LowerLeftArrow/swarr/swarrow,1:nlarr/nleftarrow,1:nrarr/nrightarrow,2:rarrw/rightsqui' +
  'garrow,1:Larr/twoheadleftarrow,1:Uarr,1:Rarr/twoheadrightarrow,1:Darr,1:larrtl/leftarrowtail,1:r' +
  'arrtl/rightarrowtail,1:LeftTeeArrow/mapstoleft,1:UpTeeArrow/mapstoup,1:RightTeeArrow/map/mapsto,' +
  '1:DownTeeArrow/mapstodown,2:hookleftarrow/larrhk,1:hookrightarrow/rarrhk,1:larrlp/looparrowleft,' +
  '1:looparrowright/rarrlp,1:harrw/leftrightsquigarrow,1:nharr/nleftrightarrow,2:Lsh/lsh,1:Rsh/rsh,' +
  '1:ldsh,1:rdsh,2:crarr,1:cularr/curvearrowleft,1:curarr/curvearrowright,3:circlearrowleft/olarr,1' +
  ':circlearrowright/orarr,1:LeftVector/leftharpoonup/lharu,1:DownLeftVector/leftharpoondown/lhard,' +
  '1:RightUpVector/uharr/upharpoonright,1:LeftUpVector/uharl/upharpoonleft,1:RightVector/rharu/righ' +
  'tharpoonup,1:DownRightVector/rhard/rightharpoondown,1:RightDownVector/dharr/downharpoonright,1:L' +
  'eftDownVector/dharl/downharpoonleft,1:RightArrowLeftArrow/rightleftarrows/rlarr,1:UpArrowDownArr' +
  'ow/udarr,1:LeftArrowRightArrow/leftrightarrows/lrarr,1:leftleftarrows/llarr,1:upuparrows/uuarr,1' +
  ':rightrightarrows/rrarr,1:ddarr/downdownarrows,1:ReverseEquilibrium/leftrightharpoons/lrhar,1:Eq' +
  'uilibrium/rightleftharpoons/rlhar,1:nLeftarrow/nlArr,1:nLeftrightarrow/nhArr,1:nRightarrow/nrArr' +
  ',1:DoubleLeftArrow/Leftarrow/lArr,1:DoubleUpArrow/Uparrow/uArr,1:DoubleRightArrow/Implies/Righta' +
  'rrow/rArr,1:DoubleDownArrow/Downarrow/dArr,1:DoubleLeftRightArrow/Leftrightarrow/hArr/iff,1:Doub' +
  'leUpDownArrow/Updownarrow/vArr,1:nwArr,1:neArr,1:seArr,1:swArr,1:Lleftarrow/lAarr,1:Rrightarrow/' +
  'rAarr,2:zigrarr,7:LeftArrowBar/larrb,1:RightArrowBar/rarrb,g:DownArrowUpArrow/duarr,8:loarr,1:ro' +
  'arr,1:hoarr,1:ForAll/forall,1:comp/complement,1:PartialD/part,1:Exists/exist,1:NotExists/nexist/' +
  'nexists,1:empty/emptyset/emptyv/varnothing,2:Del/nabla,1:Element/in/isin/isinv,1:NotElement/noti' +
  'n/notinva,2:ReverseElement/SuchThat/ni/niv,1:NotReverseElement/notni/notniva,3:Product/prod,1:Co' +
  'product/coprod,1:Sum/sum,1:minus,1:MinusPlus/mnplus/mp,1:dotplus/plusdo,2:Backslash/setminus/set' +
  'mn/smallsetminus/ssetmn,1:lowast,1:SmallCircle/compfn,2:Sqrt/radic,3:Proportional/prop/propto/va' +
  'rpropto/vprop,1:infin,1:angrt,1:ang/angle,1:angmsd/measuredangle,1:angsph,1:VerticalBar/mid/shor' +
  'tmid/smid,1:NotVerticalBar/nmid/nshortmid/nsmid,1:DoubleVerticalBar/par/parallel/shortparallel/s' +
  'par,1:NotDoubleVerticalBar/npar/nparallel/nshortparallel/nspar,1:and/wedge,1:or/vee,1:cap,1:cup,' +
  '1:Integral/int,1:Int,1:iiint/tint,1:ContourIntegral/conint/oint,1:Conint/DoubleContourIntegral,1' +
  ':Cconint,1:cwint,1:ClockwiseContourIntegral/cwconint,1:CounterClockwiseContourIntegral/awconint,' +
  '1:Therefore/there4/therefore,1:Because/becaus/because,1:ratio,1:Colon/Proportion,1:dotminus/minu' +
  'sd,2:mDDot,1:homtht,1:Tilde/sim/thicksim/thksim,1:backsim/bsim,1:ac/mstpos,1:acd,1:VerticalTilde' +
  '/wr/wreath,1:NotTilde/nsim,1:EqualTilde/eqsim/esim,1:TildeEqual/sime/simeq,1:NotTildeEqual/nsime' +
  '/nsimeq,1:TildeFullEqual/cong,1:simne,1:NotTildeFullEqual/ncong,1:TildeTilde/ap/approx/asymp/thi' +
  'ckapprox/thkap,1:NotTildeTilde/nap/napprox,1:ape/approxeq,1:apid,1:backcong/bcong,1:CupCap/asymp' +
  'eq,1:Bumpeq/HumpDownHump/bump,1:HumpEqual/bumpe/bumpeq,1:DotEqual/doteq/esdot,1:doteqdot/eDot,1:' +
  'efDot/fallingdotseq,1:erDot/risingdotseq,1:Assign/colone/coloneq,1:ecolon/eqcolon,1:ecir/eqcirc,' +
  '1:circeq/cire,2:wedgeq,1:veeeq,2:triangleq/trie,3:equest/questeq,1:NotEqual/ne,1:Congruent/equiv' +
  ',1:NotCongruent/nequiv,2:le/leq,1:GreaterEqual/ge/geq,1:LessFullEqual/lE/leqq,1:GreaterFullEqual' +
  '/gE/geqq,1:lnE/lneqq,1:gnE/gneqq,1:Lt/NestedLessLess/ll,1:Gt/NestedGreaterGreater/gg,1:between/t' +
  'wixt,1:NotCupCap,1:NotLess/nless/nlt,1:NotGreater/ngt/ngtr,1:NotLessEqual/nle/nleq,1:NotGreaterE' +
  'qual/nge/ngeq,1:LessTilde/lesssim/lsim,1:GreaterTilde/gsim/gtrsim,1:NotLessTilde/nlsim,1:NotGrea' +
  'terTilde/ngsim,1:LessGreater/lessgtr/lg,1:GreaterLess/gl/gtrless,1:NotLessGreater/ntlg,1:NotGrea' +
  'terLess/ntgl,1:Precedes/pr/prec,1:Succeeds/sc/succ,1:PrecedesSlantEqual/prcue/preccurlyeq,1:Succ' +
  'eedsSlantEqual/sccue/succcurlyeq,1:PrecedesTilde/precsim/prsim,1:SucceedsTilde/scsim/succsim,1:N' +
  'otPrecedes/npr/nprec,1:NotSucceeds/nsc/nsucc,1:sub/subset,1:Superset/sup/supset,1:nsub,1:nsup,1:' +
  'SubsetEqual/sube/subseteq,1:SupersetEqual/supe/supseteq,1:NotSubsetEqual/nsube/nsubseteq,1:NotSu' +
  'persetEqual/nsupe/nsupseteq,1:subne/subsetneq,1:supne/supsetneq,2:cupdot,1:UnionPlus/uplus,1:Squ' +
  'areSubset/sqsub/sqsubset,1:SquareSuperset/sqsup/sqsupset,1:SquareSubsetEqual/sqsube/sqsubseteq,1' +
  ':SquareSupersetEqual/sqsupe/sqsupseteq,1:SquareIntersection/sqcap,1:SquareUnion/sqcup,1:CirclePl' +
  'us/oplus,1:CircleMinus/ominus,1:CircleTimes/otimes,1:osol,1:CircleDot/odot,1:circledcirc/ocir,1:' +
  'circledast/oast,2:circleddash/odash,1:boxplus/plusb,1:boxminus/minusb,1:boxtimes/timesb,1:dotsqu' +
  'are/sdotb,1:RightTee/vdash,1:LeftTee/dashv,1:DownTee/top,1:UpTee/bot/bottom/perp,2:models,1:Doub' +
  'leRightTee/vDash,1:Vdash,1:Vvdash,1:VDash,1:nvdash,1:nvDash,1:nVdash,1:nVDash,1:prurel,2:LeftTri' +
  'angle/vartriangleleft/vltri,1:RightTriangle/vartriangleright/vrtri,1:LeftTriangleEqual/ltrie/tri' +
  'anglelefteq,1:RightTriangleEqual/rtrie/trianglerighteq,1:origof,1:imof,1:multimap/mumap,1:hercon' +
  ',1:intcal/intercal,1:veebar,2:barvee,1:angrtvb,1:lrtri,1:Wedge/bigwedge/xwedge,1:Vee/bigvee/xvee' +
  ',1:Intersection/bigcap/xcap,1:Union/bigcup/xcup,1:Diamond/diam/diamond,1:sdot,1:Star/sstarf,1:di' +
  'videontimes/divonx,1:bowtie,1:ltimes,1:rtimes,1:leftthreetimes/lthree,1:rightthreetimes/rthree,1' +
  ':backsimeq/bsime,1:curlyvee/cuvee,1:curlywedge/cuwed,1:Sub/Subset,1:Sup/Supset,1:Cap,1:Cup,1:for' +
  'k/pitchfork,1:epar,1:lessdot/ltdot,1:gtdot/gtrdot,1:Ll,1:Gg/ggg,1:LessEqualGreater/leg/lesseqgtr' +
  ',1:GreaterEqualLess/gel/gtreqless,3:cuepr/curlyeqprec,1:cuesc/curlyeqsucc,1:NotPrecedesSlantEqua' +
  'l/nprcue,1:NotSucceedsSlantEqual/nsccue,1:NotSquareSubsetEqual/nsqsube,1:NotSquareSupersetEqual/' +
  'nsqsupe,3:lnsim,1:gnsim,1:precnsim/prnsim,1:scnsim/succnsim,1:NotLeftTriangle/nltri/ntrianglelef' +
  't,1:NotRightTriangle/nrtri/ntriangleright,1:NotLeftTriangleEqual/nltrie/ntrianglelefteq,1:NotRig' +
  'htTriangleEqual/nrtrie/ntrianglerighteq,1:vellip,1:ctdot,1:utdot,1:dtdot,1:disin,1:isinsv,1:isin' +
  's,1:isindot,1:notinvc,1:notinvb,2:isinE,1:nisd,1:xnis,1:nis,1:notnivc,1:notnivb,7:barwed/barwedg' +
  'e,1:Barwed/doublebarwedge,2:LeftCeiling/lceil,1:RightCeiling/rceil,1:LeftFloor/lfloor,1:RightFlo' +
  'or/rfloor,1:drcrop,1:dlcrop,1:urcrop,1:ulcrop,1:bnot,2:profline,1:profsurf,2:telrec,1:target,6:u' +
  'lcorn/ulcorner,1:urcorn/urcorner,1:dlcorn/llcorner,1:drcorn/lrcorner,3:frown/sfrown,1:smile/ssmi' +
  'le,a:cylcty,1:profalar,8:topbot,7:ovbar,2:solbar,1p:angzarr,1g:lmoust/lmoustache,1:rmoust/rmoust' +
  'ache,3:OverBracket/tbrk,1:UnderBracket/bbrk,1:bbrktbrk,12:OverParenthesis,1:UnderParenthesis,1:O' +
  'verBrace,1:UnderBrace,3:trpezium,5:elinters,1o:blank,4l:circledS/oS,1k:HorizontalLine/boxh,2:box' +
  'v,a:boxdr,4:boxdl,4:boxur,4:boxul,4:boxvr,8:boxvl,8:boxhd,8:boxhu,8:boxvh,k:boxH,1:boxV,1:boxdR,' +
  '1:boxDr,1:boxDR,1:boxdL,1:boxDl,1:boxDL,1:boxuR,1:boxUr,1:boxUR,1:boxuL,1:boxUl,1:boxUL,1:boxvR,' +
  '1:boxVr,1:boxVR,1:boxvL,1:boxVl,1:boxVL,1:boxHd,1:boxhD,1:boxHD,1:boxHu,1:boxhU,1:boxHU,1:boxvH,' +
  '1:boxVh,1:boxVH,k:uhblk,4:lhblk,4:block,9:blk14,1:blk12,1:blk34,e:Square/squ/square,9:FilledVery' +
  'SmallSquare/blacksquare/squarf/squf,1:EmptyVerySmallSquare,2:rect,1:marker,3:fltns,2:bigtriangle' +
  'up/xutri,1:blacktriangle/utrif,1:triangle/utri,3:blacktriangleright/rtrif,1:rtri/triangleright,4' +
  ':bigtriangledown/xdtri,1:blacktriangledown/dtrif,1:dtri/triangledown,3:blacktriangleleft/ltrif,1' +
  ':ltri/triangleleft,7:loz/lozenge,1:cir,x:tridot,3:bigcirc/xcirc,9:ultri,1:urtri,1:lltri,1:EmptyS' +
  'mallSquare,1:FilledSmallSquare,9:bigstar/starf,1:star,8:phone,1e:female,2:male,u:spades/spadesui' +
  't,3:clubs/clubsuit,2:hearts/heartsuit,1:diamondsuit/diams,4:sung,3:flat,1:natur/natural,1:sharp,' +
  '4k:check/checkmark,4:cross,9:malt/maltese,m:sext,y:VerticalSeparator,q:lbbrk,1:rbbrk,2d:bsolhsub' +
  ',1:suphsol,t:LeftDoubleBracket/lobrk,1:RightDoubleBracket/robrk,1:LeftAngleBracket/lang/langle,1' +
  ':RightAngleBracket/rang/rangle,1:Lang,1:Rang,1:loang,1:roang,8:LongLeftArrow/longleftarrow/xlarr' +
  ',1:LongRightArrow/longrightarrow/xrarr,1:LongLeftRightArrow/longleftrightarrow/xharr,1:DoubleLon' +
  'gLeftArrow/Longleftarrow/xlArr,1:DoubleLongRightArrow/Longrightarrow/xrArr,1:DoubleLongLeftRight' +
  'Arrow/Longleftrightarrow/xhArr,2:longmapsto/xmap,3:dzigrarr,77:nvlArr,1:nvrArr,1:nvHarr,1:Map,7:' +
  'lbarr,1:bkarow/rbarr,1:lBarr,1:dbkarow/rBarr,1:RBarr/drbkarow,1:DDotrahd,1:UpArrowBar,1:DownArro' +
  'wBar,3:Rarrtl,3:latail,1:ratail,1:lAtail,1:rAtail,1:larrfs,1:rarrfs,1:larrbfs,1:rarrbfs,3:nwarhk' +
  ',1:nearhk,1:hksearow/searhk,1:hkswarow/swarhk,1:nwnear,1:nesear/toea,1:seswar/tosa,1:swnwar,9:ra' +
  'rrc,2:cudarrr,1:ldca,1:rdca,1:cudarrl,1:larrpl,3:curarrm,1:cularrp,8:rarrpl,3:harrcir,1:Uarrocir' +
  ',1:lurdshar,1:ldrushar,3:LeftRightVector,1:RightUpDownVector,1:DownLeftRightVector,1:LeftUpDownV' +
  'ector,1:LeftVectorBar,1:RightVectorBar,1:RightUpVectorBar,1:RightDownVectorBar,1:DownLeftVectorB' +
  'ar,1:DownRightVectorBar,1:LeftUpVectorBar,1:LeftDownVectorBar,1:LeftTeeVector,1:RightTeeVector,1' +
  ':RightUpTeeVector,1:RightDownTeeVector,1:DownLeftTeeVector,1:DownRightTeeVector,1:LeftUpTeeVecto' +
  'r,1:LeftDownTeeVector,1:lHar,1:uHar,1:rHar,1:dHar,1:luruhar,1:ldrdhar,1:ruluhar,1:rdldhar,1:lhar' +
  'ul,1:llhard,1:rharul,1:lrhard,1:UpEquilibrium/udhar,1:ReverseUpEquilibrium/duhar,1:RoundImplies,' +
  '1:erarr,1:simrarr,1:larrsim,1:rarrsim,1:rarrap,1:ltlarr,2:gtrarr,1:subrarr,2:suplarr,1:lfisht,1:' +
  'rfisht,1:ufisht,1:dfisht,6:lopar,1:ropar,5:lbrke,1:rbrke,1:lbrkslu,1:rbrksld,1:lbrksld,1:rbrkslu' +
  ',1:langd,1:rangd,1:lparlt,1:rpargt,1:gtlPar,1:ltrPar,4:vzigzag,2:vangrt,1:angrtvbd,7:ange,1:rang' +
  'e,1:dwangle,1:uwangle,1:angmsdaa,1:angmsdab,1:angmsdac,1:angmsdad,1:angmsdae,1:angmsdaf,1:angmsd' +
  'ag,1:angmsdah,1:bemptyv,1:demptyv,1:cemptyv,1:raemptyv,1:laemptyv,1:ohbar,1:omid,1:opar,2:operp,' +
  '2:olcross,1:odsold,2:olcir,1:ofcir,1:olt,1:ogt,1:cirscir,1:cirE,1:solb,1:bsolb,4:boxbox,4:trisb,' +
  '1:rtriltri,1:LeftTriangleBar,1:RightTriangleBar,c:iinfin,1:infintie,1:nvinfin,5:eparsl,1:smepars' +
  'l,1:eqvparsl,6:blacklozenge/lozf,9:RuleDelayed,2:dsol,a:bigodot/xodot,1:bigoplus/xoplus,1:bigoti' +
  'mes/xotime,2:biguplus/xuplus,2:bigsqcup/xsqcup,6:iiiint/qint,1:fpartint,3:cirfnint,1:awint,1:rpp' +
  'olint,1:scpolint,1:npolint,1:pointint,1:quatint,1:intlarhk,b:pluscir,1:plusacir,1:simplus,1:plus' +
  'du,1:plussim,1:plustwo,2:mcomma,1:minusdu,3:loplus,1:roplus,1:Cross,1:timesd,1:timesbar,2:smashp' +
  ',1:lotimes,1:rotimes,1:otimesas,1:Otimes,1:odiv,1:triplus,1:triminus,1:tritime,1:intprod/iprod,3' +
  ':amalg,1:capdot,2:ncup,1:ncap,1:capand,1:cupor,1:cupcap,1:capcup,1:cupbrcap,1:capbrcup,1:cupcup,' +
  '1:capcap,1:ccups,1:ccaps,3:ccupssm,3:And,1:Or,1:andand,1:oror,1:orslope,1:andslope,2:andv,1:orv,' +
  '1:andd,1:ord,2:wedbar,7:sdote,4:simdot,3:congdot,1:easter,1:apacir,1:apE,1:eplus,1:pluse,1:Esim,' +
  '1:Colone,1:Equal,2:ddotseq/eDDot,1:equivDD,1:ltcir,1:gtcir,1:ltquest,1:gtquest,1:LessSlantEqual/' +
  'leqslant/les,1:GreaterSlantEqual/geqslant/ges,1:lesdot,1:gesdot,1:lesdoto,1:gesdoto,1:lesdotor,1' +
  ':gesdotol,1:lap/lessapprox,1:gap/gtrapprox,1:lne/lneq,1:gne/gneq,1:lnap/lnapprox,1:gnap/gnapprox' +
  ',1:lEg/lesseqqgtr,1:gEl/gtreqqless,1:lsime,1:gsime,1:lsimg,1:gsiml,1:lgE,1:glE,1:lesges,1:gesles' +
  ',1:els/eqslantless,1:egs/eqslantgtr,1:elsdot,1:egsdot,1:el,1:eg,3:siml,1:simg,1:simlE,1:simgE,1:' +
  'LessLess,1:GreaterGreater,2:glj,1:gla,1:ltcc,1:gtcc,1:lescc,1:gescc,1:smt,1:lat,1:smte,1:late,1:' +
  'bumpE,1:PrecedesEqual/pre/preceq,1:SucceedsEqual/sce/succeq,3:prE,1:scE,1:precneqq/prnE,1:scnE/s' +
  'uccneqq,1:prap/precapprox,1:scap/succapprox,1:precnapprox/prnap,1:scnap/succnapprox,1:Pr,1:Sc,1:' +
  'subdot,1:supdot,1:subplus,1:supplus,1:submult,1:supmult,1:subedot,1:supedot,1:subE/subseteqq,1:s' +
  'upE/supseteqq,1:subsim,1:supsim,3:subnE/subsetneqq,1:supnE/supsetneqq,3:csub,1:csup,1:csube,1:cs' +
  'upe,1:subsup,1:supsub,1:subsub,1:supsup,1:suphsub,1:supdsub,1:forkv,1:topfork,1:mlcp,9:Dashv/Dou' +
  'bleLeftTee,2:Vdashl,1:Barv,1:vBar,1:vBarv,2:Vbar,1:Not,1:bNot,1:rnmid,1:cirmid,1:midcir,1:topcir' +
  ',1:nhpar,1:parsim,a:parsl,1537:fflig,1:filig,1:fllig,1:ffilig,1:ffllig,16zc:Ascr,2:Cscr,1:Dscr,3' +
  ':Gscr,3:Jscr,1:Kscr,3:Nscr,1:Oscr,1:Pscr,1:Qscr,2:Sscr,1:Tscr,1:Uscr,1:Vscr,1:Wscr,1:Xscr,1:Yscr' +
  ',1:Zscr,1:ascr,1:bscr,1:cscr,1:dscr,2:fscr,2:hscr,1:iscr,1:jscr,1:kscr,1:lscr,1:mscr,1:nscr,2:ps' +
  'cr,1:qscr,1:rscr,1:sscr,1:tscr,1:uscr,1:vscr,1:wscr,1:xscr,1:yscr,1:zscr,1h:Afr,1:Bfr,2:Dfr,1:Ef' +
  'r,1:Ffr,1:Gfr,3:Jfr,1:Kfr,1:Lfr,1:Mfr,1:Nfr,1:Ofr,1:Pfr,1:Qfr,2:Sfr,1:Tfr,1:Ufr,1:Vfr,1:Wfr,1:Xf' +
  'r,1:Yfr,2:afr,1:bfr,1:cfr,1:dfr,1:efr,1:ffr,1:gfr,1:hfr,1:ifr,1:jfr,1:kfr,1:lfr,1:mfr,1:nfr,1:of' +
  'r,1:pfr,1:qfr,1:rfr,1:sfr,1:tfr,1:ufr,1:vfr,1:wfr,1:xfr,1:yfr,1:zfr,1:Aopf,1:Bopf,2:Dopf,1:Eopf,' +
  '1:Fopf,1:Gopf,2:Iopf,1:Jopf,1:Kopf,1:Lopf,1:Mopf,2:Oopf,4:Sopf,1:Topf,1:Uopf,1:Vopf,1:Wopf,1:Xop' +
  'f,1:Yopf,2:aopf,1:bopf,1:copf,1:dopf,1:eopf,1:fopf,1:gopf,1:hopf,1:iopf,1:jopf,1:kopf,1:lopf,1:m' +
  'opf,1:nopf,1:oopf,1:popf,1:qopf,1:ropf,1:sopf,1:topf,1:uopf,1:vopf,1:wopf,1:xopf,1:yopf,1:zopf';

const MULTI =
  'NotEqualTilde:6rm.mw,NotGreaterFullEqual:6sn.mw,NotGreaterGreater:6sr.mw,NotGreaterSlantEqual:8e' +
  '6.mw,NotHumpDownHump:6ry.mw,NotHumpEqual:6rz.mw,NotLeftTriangleBar:89b.mw,NotLessLess:6sq.mw,Not' +
  'LessSlantEqual:8e5.mw,NotNestedGreaterGreater:8f6.mw,NotNestedLessLess:8f5.mw,NotPrecedesEqual:8' +
  'fj.mw,NotRightTriangleBar:89c.mw,NotSquareSubset:6tr.mw,NotSquareSuperset:6ts.mw,NotSubset:6te.6' +
  'he,NotSucceedsEqual:8fk.mw,NotSucceedsTilde:6tb.mw,NotSuperset:6tf.6he,ThickSpace:6e7.6bu,acE:6r' +
  'i.mr,bne:1p.6hx,bnequiv:6sh.6hx,caps:6qx.1e68,cups:6qy.1e68,fjlig:2u.2y,gesl:6vv.1e68,gvertneqq:' +
  '6sp.1e68,gvnE:6sp.1e68,lates:8fh.1e68,lesg:6vu.1e68,lvertneqq:6so.1e68,lvnE:6so.1e68,nGg:6vt.mw,' +
  'nGt:6sr.6he,nGtv:6sr.mw,nLl:6vs.mw,nLt:6sq.6he,nLtv:6sq.mw,nang:6qo.6he,napE:8ds.mw,napid:6rv.mw' +
  ',nbump:6ry.mw,nbumpe:6rz.mw,ncongdot:8dp.mw,nedot:6s0.mw,nesim:6rm.mw,ngE:6sn.mw,ngeqq:6sn.mw,ng' +
  'eqslant:8e6.mw,nges:8e6.mw,nlE:6sm.mw,nleqq:6sm.mw,nleqslant:8e5.mw,nles:8e5.mw,notinE:6wp.mw,no' +
  'tindot:6wl.mw,nparsl:8hp.6hx,npart:6pu.mw,npre:8fj.mw,npreceq:8fj.mw,nrarrc:84z.mw,nrarrw:6n1.mw' +
  ',nsce:8fk.mw,nsubE:8g5.mw,nsubset:6te.6he,nsubseteqq:8g5.mw,nsucceq:8fk.mw,nsupE:8g6.mw,nsupset:' +
  '6tf.6he,nsupseteqq:8g6.mw,nvap:6rx.6he,nvge:6sl.6he,nvgt:1q.6he,nvle:6sk.6he,nvlt:1o.6he,nvltrie' +
  ':6us.6he,nvrtrie:6ut.6he,nvsim:6rg.6he,race:6rh.mp,smtes:8fg.1e68,sqcaps:6tv.1e68,sqcups:6tw.1e6' +
  '8,varsubsetneq:6tm.1e68,varsubsetneqq:8gb.1e68,varsupsetneq:6tn.1e68,varsupsetneqq:8gc.1e68,vnsu' +
  'b:6te.6he,vnsup:6tf.6he,vsubnE:8gb.1e68,vsubne:6tm.1e68,vsupnE:8gc.1e68,vsupne:6tn.1e68';

module.exports = { SINGLE, MULTI };
