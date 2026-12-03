export const categories={fuels:{nl:'Brandstoffen',en:'Conventional fuels',de:'Kraftstoffe',es:'Combustibles'},renewable:{nl:'Hernieuwbare brandstoffen',en:'Renewable fuels',de:'Erneuerbare Kraftstoffe',es:'Combustibles renovables'},baseoils:{nl:'Basisoliën',en:'Base oils',de:'Basisöle',es:'Aceites base'},crude:{nl:'Ruwe olie',en:'Crude oils',de:'Rohöl',es:'Petróleo crudo'},fertilizers:{nl:'Meststoffen',en:'Fertilizers',de:'Düngemittel',es:'Fertilizantes'},feedstocks:{nl:'Grondstoffen & industrie',en:'Feedstocks & industrial',de:'Rohstoffe & Industrie',es:'Materias primas e industria'}};
const groups=[
 ['gasoline','fuels',['Benzine','Gasoline','Benzin','Gasolina'],['RON 95','RON 98','RON 100'],'MT'],
 ['diesel','fuels',['Diesel / ULSD','Diesel / ULSD','Diesel / ULSD','Diésel / ULSD'],['EN590 10ppm'],'MT'],
 ['jet','fuels',['Vliegtuigbrandstof','Jet fuel','Flugkraftstoff','Combustible de aviación'],['Jet A-1','JP-5','JP-8'],'BBL'],
 ['hfo','fuels',['Stookolie / scheepsbrandstof','Fuel oil / marine fuel','Heizöl / Schiffskraftstoff','Fuelóleo / combustible marino'],['180CST','380CST','VLSFO','LSFO','1%','3.5%'],'MT'],
 ['hvo','renewable',['HVO','HVO','HVO','HVO'],['HVO100'],'MT'],
 ['saf','renewable',['Duurzame vliegtuigbrandstof','Sustainable aviation fuel','Nachhaltiger Flugkraftstoff','Combustible de aviación sostenible'],['HEFA-SPK'],'MT'],
 ['base1','baseoils',['Basisolie Groep I','Group I base oil','Basisöl Gruppe I','Aceite base Grupo I'],['SN150','SN500','BS150'],'MT'],
 ['base2','baseoils',['Basisolie Groep II','Group II base oil','Basisöl Gruppe II','Aceite base Grupo II'],['70N','100N','150N','220N','600N'],'MT'],
 ['base3','baseoils',['Basisolie Groep III','Group III base oil','Basisöl Gruppe III','Aceite base Grupo III'],['4cSt','6cSt','8cSt'],'MT'],
 ['blco','crude',['Bonny Light ruwe olie','Bonny Light crude oil','Bonny Light Rohöl','Crudo Bonny Light'],['BLCO'],'BBL'],
 ['gcc','crude',['Ruwe olie GCC','GCC crude oil','GCC-Rohöl','Crudo del GCC'],['Cargo-specific'],'BBL'],
 ['somo','crude',['SOMO ruwe olie','SOMO crude oil','SOMO-Rohöl','Crudo SOMO'],['Basrah Medium'],'BBL'],
 ['can','fertilizers',['Kalkammonsalpeter','Calcium ammonium nitrate','Kalkammonsalpeter','Nitrato de amonio cálcico'],['CAN 26','CAN 27'],'MT'],
 ['urea','fertilizers',['Ureum 46% N','Urea 46% N','Harnstoff 46% N','Urea 46% N'],['Granular','Prilled'],'MT'],
 ['dap','fertilizers',['Diammoniumfosfaat','Diammonium phosphate','Diammoniumphosphat','Fosfato diamónico'],['DAP 18-46-0'],'MT'],
 ['npk','fertilizers',['NPK','NPK','NPK','NPK'],['15-15-15','16-16-16','20-20-20'],'MT'],
 ['rock','feedstocks',['Rotsfosfaat','Rock phosphate','Rohphosphat','Roca fosfórica'],['30% P2O5','31% P2O5','32% P2O5'],'MT'],
 ['sulphur','feedstocks',['Zwavel','Sulphur','Schwefel','Azufre'],['Granular','Prilled'],'MT'],
 ['naphtha','feedstocks',['Nafta','Naphtha','Naphtha','Nafta'],['CAS 64742-82-1'],'MT'],
 ['agu','feedstocks',['Automotive grade ureum - vaste grondstof','Automotive grade urea - solid feedstock','Automotive Grade Harnstoff - fester Rohstoff','Urea automotriz - materia prima sólida'],['AGU Prilled'],'MT'],
 ['bitumen','feedstocks',['Bitumen','Bitumen','Bitumen','Betún'],['60/70','80/100'],'MT']];
export const catalogue=groups.flatMap(([key,category,names,grades,unit])=>grades.map((grade,j)=>({id:`nex-${key}-${j}`,sku:`NEX-${key.toUpperCase()}-${j+1}`,category,grade,names:Object.fromEntries(['nl','en','de','es'].map((l,i)=>[l,names[i]+' · '+grade])),unit,price:'',currency:'USD',fromCatalogue:true})));
export const sourceLinks=[['Performance Fluids','https://nexint.eu/performance-fluids.html'],['Crude Oils','https://nexint.eu/crude-oils.html'],['Fertilizers & Feedstocks','https://nexint.eu/fertilizers-feedstocks.html']];
